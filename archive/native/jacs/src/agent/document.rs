use crate::agent::AGENT_AGREEMENT_FIELDNAME;
use crate::agent::Agent;
use crate::agent::DOCUMENT_AGENT_SIGNATURE_FIELDNAME;
use crate::agent::DOCUMENT_AGREEMENT_HASH_FIELDNAME;
use crate::agent::SHA256_FIELDNAME;
use crate::agent::SIGNATURE_CONTENT_VERSION_FIELDNAME;
use crate::agent::SIGNATURE_CONTENT_VERSION_V2;
use crate::agent::SignatureContentMode;
use crate::agent::agreement::{Agreement, subtract_vecs};
use crate::agent::boilerplate::BoilerPlate;
use crate::agent::loaders::{FileLoader, encode_document_content};
use crate::agent::security::SecurityTraits;
use crate::agent::{
    build_signature_content, build_signature_content_v2, canonicalize_json,
    extract_signature_fields, uncovered_field,
};
use crate::crypt::KeyManager;
use crate::error::JacsError;
use crate::keystore::KeyPaths;
use crate::storage::jenv::get_env_var;
use crate::storage::{MultiStorage, StorageDocumentTraits};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use jacs_core::signing::state_media_signature;
use jacs_core::verify::unsigned_sections;

use crate::crypt::hash::{hash_bytes, hash_string};
use crate::schema::utils::ValueExt;
use crate::time_utils;
use chrono::Local;
use flate2::read::GzDecoder;
use regex::Regex;
use serde::{Deserialize, Serialize};
use serde_json::Value;
use serde_json::json;
use similar::{ChangeTag, TextDiff};
use std::collections::HashMap;
use std::fmt;
use std::io::Read;
use std::path::{Component, Path, PathBuf};
use tracing::{error, warn};
use unicode_normalization::UnicodeNormalization;
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct JACSDocument {
    pub id: String,
    pub version: String,
    pub value: Value,
    pub jacs_type: String,
}

pub const EDITABLE_JACS_DOCS: &[&str] = &["config", "artifact"];

/// Compute the compatibility document checksum without reading or writing storage.
pub(crate) fn document_hash(doc: &Value) -> Result<String, JacsError> {
    let mut document = doc.clone();
    if let Some(object) = document.as_object_mut() {
        object.remove(SHA256_FIELDNAME);
    }
    Ok(hash_string(&canonicalize_json(&document)?))
}

fn decode_embedded_gzip_base64(contents_b64: &str) -> Result<Vec<u8>, JacsError> {
    decode_embedded_gzip_base64_with_limit(contents_b64, crate::schema::utils::max_document_size())
}

fn decode_embedded_gzip_base64_with_limit(
    contents_b64: &str,
    max_size: usize,
) -> Result<Vec<u8>, JacsError> {
    let decoded_contents = STANDARD.decode(contents_b64)?;
    let limit = u64::try_from(max_size)
        .ok()
        .and_then(|size| size.checked_add(1))
        .unwrap_or(u64::MAX);

    let gz_decoder = GzDecoder::new(std::io::Cursor::new(decoded_contents));
    let mut limited = gz_decoder.take(limit);
    let mut inflated_contents = Vec::new();
    limited.read_to_end(&mut inflated_contents)?;

    if inflated_contents.len() > max_size {
        return Err(JacsError::DocumentTooLarge {
            size: inflated_contents.len(),
            max_size,
        });
    }

    Ok(inflated_contents)
}
pub const DEFAULT_JACS_DOC_LEVEL: &str = "raw";

/// Names the folders outside of the data directory that attachments may be extracted to through a
/// link, written like `PATH`.
const EXTRACT_DIRECTORIES_VARIABLE: &str = "JACS_EXTRACT_DIRECTORIES";

/// The folder of the stored documents, below the root of the storage or the data directory.
const DOCUMENTS: &str = "documents";

// extend with functions for types
impl JACSDocument {
    /// Reads the id, version and type out of a document. They are not checked.
    pub(crate) fn from_value(value: Value) -> Result<Self, JacsError> {
        let field = |name: &str| {
            value.get_str(name).ok_or_else(|| {
                format!(
                    "Invalid document: missing required field '{name}'. \
                    Documents must have jacsId, jacsVersion, and jacsType fields. \
                    Use create_document_and_load() to create a properly structured document."
                )
            })
        };
        Ok(JACSDocument {
            id: field("jacsId")?,
            version: field("jacsVersion")?,
            jacs_type: field("jacsType")?,
            value,
        })
    }

    pub fn getkey(&self) -> String {
        // No need to clone, as format! macro does not take ownership
        format!("{}:{}", self.id, self.version)
    }

    pub fn getvalue(&self) -> &Value {
        // Return a reference to the value
        &self.value
    }

    pub fn getschema(&self) -> Result<String, JacsError> {
        let schemafield = "$schema";
        if let Some(schema) = self.value.get(schemafield)
            && let Some(schema_str) = schema.as_str()
        {
            return Ok(schema_str.to_string());
        }
        Err("Schema extraction failed: no schema in doc or schema is not a string".into())
    }

    /// use this to get the name of the
    pub fn getshortschema(&self) -> Result<String, JacsError> {
        let longschema = self.getschema()?;
        let re = Regex::new(r"/([^/]+)\.schema\.json$")
            .map_err(|e| format!("Invalid regex pattern: {}", e))?;

        if let Some(caps) = re.captures(&longschema)
            && let Some(matched) = caps.get(1)
        {
            return Ok(matched.as_str().to_string());
        }
        Err("Failed to extract schema name from URL".into())
    }

    pub fn agreement_unsigned_agents(
        &self,
        agreement_fieldname: Option<String>,
    ) -> Result<Vec<String>, JacsError> {
        let all_requested_agents = self.agreement_requested_agents(agreement_fieldname.clone())?;
        let all_agreement_signed_agents = self.agreement_signed_agents(agreement_fieldname)?;

        // Normalize both lists of agent IDs before comparison
        let normalized_requested_agents: Vec<String> = all_requested_agents
            .iter()
            .map(|id| {
                if let Some(pos) = id.find(':') {
                    id[0..pos].to_string()
                } else {
                    id.clone()
                }
            })
            .collect();

        let normalized_signed_agents: Vec<String> = all_agreement_signed_agents
            .iter()
            .map(|id| {
                if let Some(pos) = id.find(':') {
                    id[0..pos].to_string()
                } else {
                    id.clone()
                }
            })
            .collect();

        Ok(subtract_vecs(
            &normalized_requested_agents,
            &normalized_signed_agents,
        ))
    }

    pub fn agreement_requested_agents(
        &self,
        agreement_fieldname: Option<String>,
    ) -> Result<Vec<String>, JacsError> {
        let agreement_fieldname_key = match agreement_fieldname {
            Some(key) => key,
            _ => AGENT_AGREEMENT_FIELDNAME.to_string(),
        };
        let value: &serde_json::Value = &self.value;
        if let Some(jacs_agreement) = value.get(agreement_fieldname_key)
            && let Some(agents) = jacs_agreement.get("agentIDs")
            && let Some(agents_array) = agents.as_array()
        {
            return Ok(agents_array
                .iter()
                .filter_map(|v| v.as_str().map(|s| s.to_string()))
                .collect());
        }
        Err("Agreement lookup failed: no agreement or agents in agreement".into())
    }

    pub fn signing_agent(&self) -> Result<String, JacsError> {
        let value: &serde_json::Value = &self.value;
        if let Some(jacs_signature) = value.get(DOCUMENT_AGENT_SIGNATURE_FIELDNAME) {
            // Use ok_or_else for better error message if agentID is missing or not a string
            return Ok(jacs_signature
                .get("agentID")
                .ok_or_else(|| "Missing 'agentID' in signature".to_string())?
                .as_str() // Assuming agentID should be a string
                .ok_or_else(|| "'agentID' in signature is not a string".to_string())?
                .to_string());
        }
        Err("Agreement lookup failed: no agreement or signatures in agreement".into())
    }

    pub fn signing_agent_str(&self) -> Result<&str, JacsError> {
        let value: &serde_json::Value = &self.value;
        if let Some(jacs_signature) = value.get(DOCUMENT_AGENT_SIGNATURE_FIELDNAME) {
            return Ok(jacs_signature
                .get("agentID")
                .ok_or_else(|| "Missing 'agentID' in signature".to_string())?
                .as_str()
                .ok_or_else(|| "'agentID' in signature is not a string".to_string())?);
        }
        Err("Agreement lookup failed: no agreement or signatures in agreement".into())
    }

    pub fn agreement_signed_agents(
        &self,
        agreement_fieldname: Option<String>,
    ) -> Result<Vec<String>, JacsError> {
        let agreement_fieldname_key = match agreement_fieldname {
            Some(key) => key,
            _ => AGENT_AGREEMENT_FIELDNAME.to_string(),
        };
        let value: &serde_json::Value = &self.value;
        if let Some(jacs_agreement) = value.get(agreement_fieldname_key)
            && let Some(signatures) = jacs_agreement.get("signatures")
            && let Some(signatures_array) = signatures.as_array()
        {
            let mut signed_agents: Vec<String> = Vec::<String>::new();
            for signature in signatures_array {
                // Use ok_or_else for better error message
                let agentid: String = signature["agentID"]
                    .as_str()
                    .ok_or_else(|| {
                        format!("'agentID' in signature {:?} is not a string", signature)
                    })?
                    .to_string();
                signed_agents.push(agentid);
            }
            return Ok(signed_agents);
        }
        Err("Agreement lookup failed: no agreement or signatures in agreement".into())
    }
}

impl fmt::Display for JACSDocument {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        let json_string = serde_json::to_string_pretty(&self.value).map_err(|_| fmt::Error)?;
        write!(f, "{}", json_string)
    }
}

pub trait DocumentTraits {
    /// Verify the supplied value without importing it or looking it up by ID.
    fn verify_document_signature_value(
        &mut self,
        document_value: &Value,
        signature_key_from: Option<&str>,
        fields: Option<&[String]>,
        public_key: Option<Vec<u8>>,
        public_key_enc_type: Option<String>,
    ) -> Result<(), JacsError>;
    /// Resolve a public key and verify this exact value as cryptographic integrity.
    /// Discovery does not establish that the key is authorized for an identity.
    fn verify_external_document_signature_value(
        &mut self,
        json_value: &Value,
    ) -> Result<(), JacsError>;
    fn verify_document_signature(
        &mut self,
        document_key: &str,
        signature_key_from: Option<&str>,
        fields: Option<&[String]>,
        public_key: Option<Vec<u8>>,
        public_key_enc_type: Option<String>,
    ) -> Result<(), JacsError>;
    fn archive_old_version(&mut self, original_document: &JACSDocument) -> Result<(), JacsError>;
    fn validate_document_with_custom_schema(
        &self,
        schema_path: &str,
        json: &Value,
    ) -> Result<(), String>;
    fn create_document_and_load(
        &mut self,
        json: &str,
        attachments: Option<Vec<String>>,
        embed: Option<bool>,
    ) -> Result<JACSDocument, JacsError>;
    fn load_all(
        &mut self,
        store: bool,
        load_only_recent: bool,
    ) -> Result<Vec<JACSDocument>, Vec<JacsError>>;
    /// Takes in a document that was given from outside, so that other calls can name it by its key.
    ///
    /// Checks its schema and its hash. The result does not say whether its signature is valid, but
    /// only a document with a valid one is stored for good, see [`Agent::keep_document`]. Fails if
    /// a document with other signed content is stored under its id and version.
    ///
    /// Until the next call of this function, calls that name this document by its key use what was
    /// given here, also if a copy with other unsigned sections is stored. For the exceptions, see
    /// [`DocumentTraits::get_document`] and [`DocumentTraits::store_jacs_document`]. To work on the
    /// returned document itself, use [`Agent::load_given_document`] and functions that take a
    /// document, such as [`Agent::sign_agreement_document`].
    fn load_document(&mut self, document_string: &str) -> Result<JACSDocument, JacsError>;
    fn remove_document(&mut self, document_key: &str) -> Result<JACSDocument, JacsError>;
    fn copy_document(&mut self, document_key: &str) -> Result<JACSDocument, JacsError>;
    /// Stores a document that this agent has just signed or verified. For any other document, use
    /// [`DocumentTraits::load_document`]: the first document under a key stays there. If this agent
    /// has loaded another one with the same key, the key means the one stored here from now on.
    fn store_jacs_document(&mut self, value: &Value) -> Result<JACSDocument, JacsError>;
    fn hash_doc(&self, doc: &Value) -> Result<String, JacsError>;
    /// The document with this key that [`DocumentTraits::load_document`] took in last or, if that
    /// was another one, the stored document or else the unverified one that was kept.
    ///
    /// Fails if another document was stored under this key after the agent loaded one. If a program
    /// has only added signatures to the stored copy of an Agreement v1 since then, that copy is
    /// returned.
    fn get_document(&self, document_key: &str) -> Result<JACSDocument, JacsError>;
    fn get_document_keys(&mut self) -> Vec<String>;
    fn get_document_signature_date(&mut self, document_key: &str) -> Result<String, JacsError>;
    fn get_document_signature_agent_id(&mut self, document_key: &str) -> Result<String, JacsError>;
    fn verify_external_document_signature(&mut self, document_key: &str) -> Result<(), JacsError>;
    fn diff_json_strings(&self, json1: &str, json2: &str) -> Result<(String, String), JacsError>;
    /// export_embedded if there is embedded files recreate them, default false
    fn save_document(
        &mut self,
        document_key: &str,
        output_filename: Option<String>,
        export_embedded: Option<bool>,
        extract_only: Option<bool>,
    ) -> Result<(), JacsError>;
    fn update_document(
        &mut self,
        document_key: &str,
        new_document_string: &str,
        attachments: Option<Vec<String>>,
        embed: Option<bool>,
    ) -> Result<JACSDocument, JacsError>;
    fn create_file_json(
        &mut self,
        filepath: &str,
        embed: bool,
    ) -> Result<serde_json::Value, JacsError>;
    fn verify_document_files(&mut self, document: &Value) -> Result<(), JacsError>;
    /// util function for parsing arguments for attachments
    ///
    /// Returns the files that the agent's own storage holds for this argument. Any other path is
    /// returned unchanged, so that signing reads it from the local disk or fails. An empty folder
    /// gives `None`.
    fn parse_attachement_arg(&mut self, attachments: Option<&str>) -> Option<Vec<String>>;
    fn diff_strings(&self, string_one: &str, string_two: &str) -> (String, String, String);

    /// Creates and signs multiple documents in a batch operation.
    ///
    /// This is more efficient than calling `create_document_and_load` repeatedly
    /// because it amortizes key decryption overhead across all documents.
    ///
    /// # Arguments
    ///
    /// * `documents` - A slice of JSON strings representing documents to sign
    ///
    /// # Returns
    ///
    /// A vector of `JACSDocument` objects, one for each input document, in the
    /// same order as the input slice.
    ///
    /// # Errors
    ///
    /// Returns an error if creating/signing any document fails. Documents created
    /// before the failure are stored but the partial results are not returned
    /// (all-or-nothing return semantics).
    fn create_documents_batch(
        &mut self,
        documents: &[&str],
    ) -> Result<Vec<JACSDocument>, JacsError>;
}

/// Builds one entry of `jacsFiles`.
fn file_json(file: &Path, recorded_path: &str, base64_contents: String, embed: bool) -> Value {
    let mut file_json = json!({
        "mimetype": mime_guess::from_path(file).first_or_octet_stream().to_string(),
        "path": recorded_path,
        "embed": embed,
        "sha256": hash_bytes(base64_contents.as_bytes())
    });
    if embed {
        file_json["contents"] = json!(base64_contents);
    }
    file_json
}

/// Finds a file or folder on the local disk, starting at the current folder.
///
/// Returns its real absolute path and the absolute paths of all files that it stands for. The last
/// part of the path keeps the caller's name, also when it is a link.
fn find_local_files(path: &Path) -> std::io::Result<(PathBuf, Vec<PathBuf>)> {
    let found = match (path.parent(), path.file_name()) {
        (Some(parent), Some(name)) => Path::new(".").join(parent).canonicalize()?.join(name),
        _ => path.canonicalize()?,
    };
    let metadata = found.metadata()?;
    let files = if metadata.is_dir() {
        MultiStorage::_new("fs".to_string(), found.clone())
            .and_then(|folder| folder.list("", None))
            .map_err(std::io::Error::other)?
            .iter()
            .map(|file| found.join(file))
            .collect()
    } else if metadata.is_file() {
        vec![found.clone()]
    } else {
        return Err(std::io::Error::other("it is not a regular file"));
    };
    Ok((found, files))
}

impl Agent {
    /// Returns the `jacsFiles` entries for one attachment: a file, or every file in a folder.
    ///
    /// The agent's own storage comes first, then the local disk. An empty folder gives no entries.
    /// A path that cannot be read is an error, so that no document is signed without a file that
    /// the caller asked for.
    fn attach(&mut self, path: &str, embed: bool) -> Result<Vec<Value>, JacsError> {
        if let Some(stored) = self.stored_attachments(path) {
            if let Some(root) = self.storage.root()
                && let Ok(chosen) = root.join(path).canonicalize()
                && let Ok(other) = Path::new(path).canonicalize()
                && chosen != other
            {
                eprintln!(
                    "Warning: attaching '{}' from the folder of the agent, not '{}'",
                    chosen.display(),
                    other.display()
                );
            }
            return stored
                .iter()
                .map(|file| self.create_file_json(file, embed))
                .collect();
        }

        let (attached, files) = self.local_attachments(path)?;
        if !embed && !files.is_empty() && self.storage.is_memory() {
            // Verification looks for a file that is not embedded in the storage of the agent, so
            // the document would be invalid for the agent that signed it.
            eprintln!(
                "Warning: '{path}' is not in the signed document. An ephemeral agent can only attach a file with embed=true."
            );
            return Ok(Vec::new());
        }
        files
            .iter()
            .map(|file| {
                let contents = std::fs::read(file).map_err(|error| JacsError::FileReadFailed {
                    path: file.display().to_string(),
                    reason: error.to_string(),
                })?;
                let recorded_path = self.recorded_attachment_path(file, &attached);
                let base64_contents = encode_document_content(&contents)?;
                Ok(file_json(file, &recorded_path, base64_contents, embed))
            })
            .collect()
    }

    /// The names of the files that an attachment stands for in the agent's own storage, if any.
    fn stored_attachments(&self, path: &str) -> Option<Vec<String>> {
        let given = Path::new(path);
        let has_folder = match self.storage.root() {
            // Listed names start at the storage root. For a folder outside of it, and for every
            // folder when the root is "/", they would be absolute paths without the first slash.
            Some(root) => {
                root.parent().is_some() && (given.is_relative() || given.starts_with(root))
            }
            // A folder in memory is only a prefix, such as `documents` for what the agent signed.
            None => !(self.storage.is_memory() && given.exists()),
        };
        if has_folder
            && let Ok(files) = self.storage.list(path, None)
            && !files.is_empty()
        {
            return Some(files);
        }
        matches!(self.storage.file_exists(path, None), Ok(true)).then(|| vec![path.to_string()])
    }

    /// Finds an attachment on the local disk, from the current folder or else from the folder of
    /// the agent. See [`find_local_files`].
    fn local_attachments(&self, path: &str) -> Result<(PathBuf, Vec<PathBuf>), JacsError> {
        let found = find_local_files(Path::new(path))
            .or_else(|error| match self.storage.root() {
                Some(root) => find_local_files(&root.join(path)).map_err(|_| error),
                None => Err(error),
            })
            .map_err(|error| match error.kind() {
                std::io::ErrorKind::NotFound => JacsError::FileNotFound {
                    path: path.to_string(),
                },
                _ => JacsError::FileReadFailed {
                    path: path.to_string(),
                    reason: error.to_string(),
                },
            })?;
        if found.1.is_empty() {
            eprintln!("No files to attach in: {}", path);
        }
        Ok(found)
    }

    /// The path that a document records for `file`, which belongs to the attachment `attached`.
    ///
    /// Never disclose an absolute server path in signed `jacsFiles[].path`: normalize to a
    /// data-directory-relative POSIX path when under the configured data directory, or fall back
    /// to the file basename, with its place in the folder when a whole folder is attached.
    fn recorded_attachment_path(&self, file: &Path, attached: &Path) -> String {
        let rel_to_data = self
            .config
            .as_ref()
            .and_then(|c| c.jacs_data_directory().as_deref())
            .and_then(|data_dir| {
                let canon_dir = std::fs::canonicalize(data_dir).ok()?;
                let canon_file = std::fs::canonicalize(file).ok()?;
                canon_file
                    .strip_prefix(&canon_dir)
                    .ok()
                    .map(|p| p.to_string_lossy().replace('\\', "/"))
            });
        rel_to_data.unwrap_or_else(|| {
            file.strip_prefix(attached.parent().unwrap_or(attached))
                .unwrap_or(file)
                .components()
                .map(|part| part.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/")
        })
    }

    /// Reads a document that was given from outside: checks its schema and its hash, not its
    /// signature. Nothing is stored, and no stored document is used.
    pub fn read_document(&mut self, document_string: &str) -> Result<JACSDocument, JacsError> {
        let value = self.validate_header(document_string)?;
        JACSDocument::from_value(value)
    }

    /// Keeps a previously read document, rejecting conflicting signed content under the same key.
    pub fn keep_taken_document(&mut self, document: &JACSDocument) -> Result<(), JacsError> {
        let verified = self.verify_given_signature(&document.value);
        if let Kept::Other(reason) = self.keep_checked_document(document, verified)? {
            let key = document.getkey();
            return Err(JacsError::DocumentError(format!(
                "The given document differs from the stored document with the same id and \
                 version, {key}. {reason}. If the given one is the right one, move the stored \
                 one away: it is documents/{key}.json in the storage of the agent, and \
                 Agent::remove_document moves it to the archive"
            )));
        }
        Ok(())
    }

    /// Reads a document that was given from outside and keeps it, see [`Agent::keep_document`].
    ///
    /// Returns an error if a conflicting document with other signed content already stays under
    /// this key.
    pub fn take_in_document(&mut self, document_string: &str) -> Result<JACSDocument, JacsError> {
        let document = self.read_document(document_string)?;
        self.keep_taken_document(&document)?;
        Ok(document)
    }

    /// Validates that a document has the required legacy Agreement v1 structure and
    /// matching agreement hash before persisting it.
    pub fn validate_agreement_v1_input(
        &self,
        document: &JACSDocument,
        agreement_fieldname: Option<&str>,
    ) -> Result<(), JacsError> {
        let fieldname = agreement_fieldname.unwrap_or(AGENT_AGREEMENT_FIELDNAME);
        let claimed_hash = document
            .value
            .get(DOCUMENT_AGREEMENT_HASH_FIELDNAME)
            .and_then(Value::as_str)
            .ok_or_else(|| JacsError::DocumentMalformed {
                field: DOCUMENT_AGREEMENT_HASH_FIELDNAME.to_string(),
                reason: format!("{} missing", DOCUMENT_AGREEMENT_HASH_FIELDNAME),
            })?;
        if document
            .value
            .get(fieldname)
            .and_then(Value::as_object)
            .is_none()
        {
            return Err(JacsError::DocumentMalformed {
                field: fieldname.to_string(),
                reason: format!("document has no agreement object field '{fieldname}'"),
            });
        }
        let calculated_hash = self.agreement_hash(document.value.clone(), fieldname)?;
        if claimed_hash != calculated_hash {
            return Err(JacsError::DocumentError(format!(
                "Agreement verification failed: agreement hashes do not match (claimed {}, calculated {})",
                claimed_hash, calculated_hash
            )));
        }
        Ok(())
    }

    /// Like [`DocumentTraits::load_document`], for a caller that goes on with the returned document
    /// and not with its key: what the key means to other calls stays the same.
    pub fn load_given_document(
        &mut self,
        document_string: &str,
    ) -> Result<JACSDocument, JacsError> {
        let document = self.read_document(document_string).map_err(|e| {
            error!("ERROR document ERROR {}", e);
            JacsError::from(e.to_string())
        })?;
        let verified = self.verify_given_signature(&document.value);
        if let Kept::Other(reason) = self.keep_checked_document(&document, verified)? {
            let key = document.getkey();
            return Err(JacsError::DocumentError(format!(
                "The given document differs from the stored document with the same id and \
                 version, {key}. {reason}. If the given one is the right one, move the stored \
                 one away: it is documents/{key}.json in the storage of the agent, and \
                 Agent::remove_document moves it to the archive"
            )));
        }
        Ok(document)
    }

    fn has_loaded(&self, document_key: &str) -> bool {
        let loaded = self.last_loaded.as_ref();
        loaded.is_some_and(|loaded| loaded.document.getkey() == document_key)
    }

    /// From now on, the key means this document, and not what else has the same key.
    fn remember_document(&mut self, document: JACSDocument) {
        // Another agent can use the same storage and store one at this moment, so ask it again.
        let stored = self.storage.get_document(&document.getkey()).ok();
        self.last_loaded = Some(LoadedDocument {
            other_copy: stored
                .map(|stored| stored.value)
                .filter(|stored| *stored != document.value),
            document,
        });
    }

    /// Stores a document that was given from outside if its signature is valid.
    ///
    /// A stored version never changes, so a document that only looks like the genuine one must not
    /// get there first. If the signature cannot be verified, because it is wrong or because the key
    /// of the signer is not known, the document is kept apart: [`DocumentTraits::get_document`]
    /// finds it while no other one is stored under its key, and no list names it.
    /// `JACS_STORE_UNVERIFIED_DOCUMENTS=true` stores it like all others.
    ///
    /// The document that is stored first stays. A given one with a valid signature takes its place
    /// in two cases:
    ///
    /// - The key of the stored one's signer was found, and its signature is wrong. If that cannot
    ///   be decided, for example because the key is not known, the stored one stays.
    /// - Both have the same signed content, and only the stored one has sections that the signature
    ///   does not account for, or lacks its agreement. An Agreement v1 keeps the agreement beside
    ///   the signature, so nothing tells which of two different ones is genuine.
    ///
    /// Returns false if a document with other signed content stays under this key.
    pub fn keep_document(&mut self, document: &JACSDocument) -> Result<bool, JacsError> {
        let verified = self.verify_given_signature(&document.value);
        let kept = self.keep_checked_document(document, verified)?;
        Ok(!matches!(kept, Kept::Other(_)))
    }

    /// Like [`Agent::keep_document`], for a document whose signature has just been verified or not.
    pub(crate) fn keep_checked_document(
        &mut self,
        document: &JACSDocument,
        verified: Result<(), JacsError>,
    ) -> Result<Kept, JacsError> {
        let key = document.getkey();
        // Loop at most twice: if an atomic create-if-absent loses a concurrent race
        // to another writer, re-evaluate against the newly stored primary document.
        for _attempt in 0..2 {
            if self.storage.document_exists(&key)? {
                let stored = match self.storage.get_document(&key) {
                    Ok(stored) => stored.value,
                    Err(error @ JacsError::StorageError(_)) => return Err(error),
                    Err(error) => {
                        return Ok(Kept::Other(format!(
                            "The stored one is not readable: {error}"
                        )));
                    }
                };
                // Compare what is signed: 1 and 1.0 are the same number there.
                if canonicalize_json(&stored)? == canonicalize_json(&document.value)? {
                    // Clean up any stale unverified copy left behind by an earlier failed cleanup.
                    self.storage
                        .drop_unverified_document(&key, &document.value)?;
                    return Ok(Kept::Stored);
                }
                if let Some(kept) = self.stays_stored(&stored, &document.value, &verified) {
                    if matches!(kept, Kept::OtherCopy) {
                        warn!(
                            event = "document_copy_not_stored",
                            document_id = %key,
                            "The stored document has the same signed content as the given one, but not \
                             the same sections beside it. This call uses the given one, and the \
                             stored one stays"
                        );
                    }
                    return Ok(kept);
                }
                warn!(
                    event = "stored_document_replaced",
                    document_id = %key,
                    "The stored document has no valid signature, or sections that its signature does \
                     not account for. It makes room for the genuine one and moves to the archive"
                );
                return match verified {
                    Err(error) if !crate::config::store_unverified_documents() => {
                        warn!(
                            event = "document_kept_unverified",
                            document_id = %key,
                            error = %error,
                            "The signature of the document is not verified, so it is not stored with the \
                             others. Add the key of its signer and load it again, or set \
                             JACS_STORE_UNVERIFIED_DOCUMENTS=true"
                        );
                        self.storage.keep_unverified_document(document)?;
                        self.storage
                            .rename_file(
                                &format!("documents/{key}.json"),
                                &format!("documents/archive/{key}.json"),
                            )
                            .map_err(|e| JacsError::StorageError(e.to_string()))?;
                        Ok(Kept::Unverified)
                    }
                    _ => {
                        self.storage
                            .replace_primary_document(&key, &stored, document)?;
                        self.storage
                            .drop_unverified_document(&key, &document.value)?;
                        Ok(Kept::Stored)
                    }
                };
            }
            match verified {
                Err(error) if !crate::config::store_unverified_documents() => {
                    warn!(
                        event = "document_kept_unverified",
                        document_id = %key,
                        error = %error,
                        "The signature of the document is not verified, so it is not stored with the \
                         others. Add the key of its signer and load it again, or set \
                         JACS_STORE_UNVERIFIED_DOCUMENTS=true"
                    );
                    self.storage.keep_unverified_document(document)?;
                    return Ok(Kept::Unverified);
                }
                _ => {
                    if self.storage.store_document_if_absent(document)? {
                        self.storage
                            .drop_unverified_document(&key, &document.value)?;
                        return Ok(Kept::Stored);
                    }
                    // Another writer created primary storage concurrently; re-evaluate it.
                }
            }
        }
        Err(JacsError::StorageError(format!(
            "Concurrent storage update raced while storing document {key}"
        )))
    }

    /// Decides between two different documents with the same key. `None` means that the given one
    /// takes the place of the stored one, see [`Agent::keep_document`].
    fn stays_stored(
        &self,
        stored: &Value,
        given: &Value,
        verified: &Result<(), JacsError>,
    ) -> Option<Kept> {
        // For v2 signatures, a field that should be signed and is not makes the given one
        // another document. Legacy v1 signatures support explicit field subsets.
        let is_v2 = given[DOCUMENT_AGENT_SIGNATURE_FIELDNAME]
            .get(SIGNATURE_CONTENT_VERSION_FIELDNAME)
            .is_some();
        let is_copy = has_same_signed_content(stored, given)
            && (!is_v2
                || extract_signature_fields(given, DOCUMENT_AGENT_SIGNATURE_FIELDNAME)
                    .is_some_and(|fields| uncovered_field(given, &fields).is_none()));
        let signature =
            |document: &Value| document[DOCUMENT_AGENT_SIGNATURE_FIELDNAME]["signature"].clone();
        // With the same signature, both are genuine or none is.
        if !(is_copy && signature(stored) == signature(given)) {
            if let Err(error) = verified {
                return Some(Kept::Other(format!(
                    "The signature of the given one is not verified: {error}"
                )));
            }
            match self.has_valid_signature(stored) {
                Ok(false) => return None,
                Ok(true) if is_copy => {}
                Ok(true) => {
                    return Some(Kept::Other(
                        "The signature of the stored one is valid".to_string(),
                    ));
                }
                Err(error) => {
                    return Some(Kept::Other(format!(
                        "The signature of the stored one cannot be checked, so it may be the \
                         genuine one. Add the key of its signer and try again: {error}"
                    )));
                }
            }
        }
        let is_better = verified.is_ok()
            && self
                .sections_beside_signature(given)
                .is_some_and(|expected| {
                    let has_these = |document| unsigned_sections(document) == expected;
                    has_these(given) && !has_these(stored)
                });
        (!is_better).then_some(Kept::OtherCopy)
    }

    /// The sections that belong in this document although its signature does not cover them, or
    /// `None` if that is not known.
    fn sections_beside_signature(&self, document: &Value) -> Option<&'static [&'static str]> {
        let fields = extract_signature_fields(document, DOCUMENT_AGENT_SIGNATURE_FIELDNAME)?;
        let is_signed = |name: &str| fields.iter().any(|field| field == name);
        // An Agreement v2 has its signatures in the signed content.
        if !is_signed(DOCUMENT_AGREEMENT_HASH_FIELDNAME) || is_signed("agreementSignatures") {
            return Some(&[]);
        }
        // For an Agreement v1, the signed hash covers all but the field with the agreement.
        let has_agreement_in = |name: &str| {
            self.agreement_hash(document.clone(), name)
                .is_ok_and(|hash| document[DOCUMENT_AGREEMENT_HASH_FIELDNAME] == hash.as_str())
        };
        if has_agreement_in(AGENT_AGREEMENT_FIELDNAME) {
            return Some(&[AGENT_AGREEMENT_FIELDNAME]);
        }
        fields
            .iter()
            .any(|name| document[name]["agentIDs"].is_array() && has_agreement_in(name))
            .then_some(&[])
    }

    /// Signs a new version of the given document. A stored one with the same id and version is not
    /// used.
    pub fn update_given_document(
        &mut self,
        original_document: &JACSDocument,
        new_document_string: &str,
        attachments: Option<Vec<String>>,
        embed: Option<bool>,
    ) -> Result<JACSDocument, JacsError> {
        let document_key = original_document.getkey();
        let mut new_document: Value = self.schema.validate_header(new_document_string)?;
        let value = original_document.value.clone();
        let original_signer_id = value
            .get(DOCUMENT_AGENT_SIGNATURE_FIELDNAME)
            .and_then(|sig| sig.get("agentID"))
            .and_then(|id| id.as_str())
            .ok_or_else(|| JacsError::DocumentMalformed {
                field: "jacsSignature.agentID".to_string(),
                reason: format!(
                    "Cannot update '{}': original document is missing signer identity",
                    document_key
                ),
            })?;
        let editor_id = self.id.as_deref().ok_or(JacsError::AgentNotLoaded)?;

        // Agreement documents are collaborative: any listed agreement participant
        // may apply updates (e.g., adding signatures, chaos/tamper simulation tests).
        // Non-agreement documents remain owner-only.
        let editor_id_normalized = editor_id.split(':').next().unwrap_or(editor_id);
        let is_agreement_participant = value
            .get(AGENT_AGREEMENT_FIELDNAME)
            .and_then(|agreement| agreement.get("agentIDs"))
            .and_then(|ids| ids.as_array())
            .map(|ids| {
                ids.iter().any(|id| {
                    id.as_str()
                        .map(|raw| raw.split(':').next().unwrap_or(raw) == editor_id_normalized)
                        .unwrap_or(false)
                })
            })
            .unwrap_or(false);

        if editor_id != original_signer_id && !is_agreement_participant {
            return Err(JacsError::DocumentError(format!(
                "Document '{}' is owned by '{}' and cannot be updated by '{}'",
                document_key, original_signer_id, editor_id
            )));
        }
        let jacs_level = new_document
            .get_str("jacsLevel")
            .unwrap_or(DEFAULT_JACS_DOC_LEVEL.to_string());
        if !EDITABLE_JACS_DOCS.contains(&jacs_level.as_str()) {
            return Err(JacsError::DocumentError(format!(
                "JACS docs of type {} are not editable",
                jacs_level
            )));
        };

        let mut files_array: Vec<Value> = new_document
            .get("jacsFiles")
            .and_then(|files| files.as_array())
            .cloned()
            .unwrap_or_else(Vec::new);

        // now re-verify these files

        self.verify_document_files(&new_document)?;
        if let Some(attachment_list) = attachments {
            for attachment_path in attachment_list {
                let attached = self.attach(&attachment_path, embed.unwrap_or(false))?;
                if attached.is_empty() {
                    return Err(JacsError::FileReadFailed {
                        path: attachment_path,
                        reason: "there is nothing to attach".to_string(),
                    });
                }
                files_array.extend(attached);
            }
        }

        // Create a new "files" field in the document
        if let Some(instance_map) = new_document.as_object_mut() {
            instance_map.insert("jacsFiles".to_string(), Value::Array(files_array));
        }

        // check that new document has same id, value, hash as old
        let orginal_id = &value.get_str("jacsId");
        let orginal_version = &value.get_str("jacsVersion");
        // check which fields are different
        let new_doc_orginal_id = &new_document.get_str("jacsId");
        let new_doc_orginal_version = &new_document.get_str("jacsVersion");
        if (orginal_id != new_doc_orginal_id) || (orginal_version != new_doc_orginal_version) {
            return Err(JacsError::DocumentMalformed {
                field: "jacsId/jacsVersion".to_string(),
                reason: format!(
                    "The id/versions do not match found for key: {}. {:?}{:?}",
                    document_key, new_doc_orginal_id, new_doc_orginal_version
                ),
            });
        }

        //TODO  show diff

        // validate schema
        let new_version = Uuid::new_v4().to_string();
        let last_version = &value["jacsVersion"];
        let versioncreated = time_utils::now_rfc3339();

        new_document["jacsPreviousVersion"] = last_version.clone();
        new_document["jacsVersion"] = json!(new_version.to_string());
        new_document["jacsVersionDate"] = json!(versioncreated.to_string());
        // get all fields but reserved
        new_document[DOCUMENT_AGENT_SIGNATURE_FIELDNAME] =
            self.signing_procedure(&new_document, None, DOCUMENT_AGENT_SIGNATURE_FIELDNAME)?;

        // hash new version
        let document_hash = self.hash_doc(&new_document)?;
        new_document[SHA256_FIELDNAME] = json!(document_hash.to_string());

        self.store_jacs_document(&new_document)
    }

    /// Writes the given document, the files in it, or both below the data directory. A stored one
    /// with the same id and version is not used.
    pub fn save_given_document(
        &mut self,
        document: &JACSDocument,
        output_filename: Option<String>,
        export_embedded: Option<bool>,
        extract_only: Option<bool>,
    ) -> Result<(), JacsError> {
        let document_string: String = serde_json::to_string_pretty(&document.value)?;

        let is_extract_only = extract_only.unwrap_or_default();

        // Check every place before anything is written.
        let mut exports: Vec<(&str, String)> = Vec::new();
        if export_embedded.unwrap_or_default()
            && let Some(jacs_files) = document.value["jacsFiles"].as_array()
        {
            for item in jacs_files {
                if item["embed"].as_bool().unwrap_or(false) {
                    let contents = item["contents"].as_str().ok_or("Contents not found")?;
                    let path = item["path"].as_str().ok_or("Path not found")?;
                    let export_path = self.attachment_export_path(path)?;
                    self.check_document_export(path, &export_path, contents)?;
                    exports.push((contents, export_path));
                }
            }
        }

        if !is_extract_only {
            let _ = self.fs_document_save(&document.getkey(), &document_string, output_filename)?;
        }

        if !exports.is_empty()
            && let Err(e) = self.check_data_directory()
        {
            error!("Failed to check data directory: {}", e);
        }
        for (contents, export_path) in exports {
            let inflated_contents = decode_embedded_gzip_base64(contents)?;

            let storage = self.storage.clone();

            // Backup the existing file if it exists
            if storage.file_exists(&export_path, None)? {
                let backup_path = format!(
                    "{}.{}.bkp",
                    export_path,
                    Local::now().format("%Y%m%d_%H%M%S")
                );
                storage.rename_file(&export_path, &backup_path)?;
            }

            // Save the inflated contents to the file
            storage.save_file(&export_path, &inflated_contents)?;

            // Mark the file as not executable
            #[cfg(not(target_arch = "wasm32"))]
            if !self.use_filesystem() {
                self.mark_file_not_executable(Path::new(&export_path))?;
            }
        }
        Ok(())
    }

    /// Checks the hash and the signature of this exact value, with the key of its signer. Files
    /// that it names but does not contain are not read.
    fn verify_given_signature(&self, value: &Value) -> Result<(), JacsError> {
        self.verify_hash(value)?;
        let key = crate::key_resolution::resolve_document_key(self, value)?;
        self.signature_verification_procedure(
            value,
            None,
            DOCUMENT_AGENT_SIGNATURE_FIELDNAME,
            key.public_key,
            Some(key.algorithm),
            None,
            None,
        )
    }

    /// Whether the signature fits its content and the key of its signer, and nothing else: no
    /// policy counts. Fails if that cannot be decided, for example because the key is not found.
    fn has_valid_signature(&self, value: &Value) -> Result<bool, JacsError> {
        let key = crate::key_resolution::resolve_document_key(self, value)?;
        let name = DOCUMENT_AGENT_SIGNATURE_FIELDNAME;
        let signature = &value[name];
        let version = signature.get(SIGNATURE_CONTENT_VERSION_FIELDNAME);
        if version.is_some_and(|version| version != SIGNATURE_CONTENT_VERSION_V2)
            || !crate::crypt::can_verify_algorithm(&key.algorithm)
        {
            return Err(JacsError::CryptoError(
                "This version of JACS does not know this kind of signature".to_string(),
            ));
        }
        let fields = extract_signature_fields(value, name);
        let content = if version.is_some() {
            let fields = fields.unwrap_or_default();
            if uncovered_field(value, &fields).is_some() {
                return Ok(false);
            }
            build_signature_content_v2(value, fields, name, signature)
        } else {
            build_signature_content(value, fields, name, SignatureContentMode::CanonicalV2)
                .map(|(content, _)| content)
        };
        // A signed field that is missing makes the signature wrong.
        Ok(content.is_ok_and(|content| {
            let signature = signature["signature"].as_str().unwrap_or_default();
            self.verify_string(
                &content,
                signature.trim_matches('"'),
                key.public_key,
                Some(key.algorithm),
            )
            .is_ok()
        }))
    }

    /// Returns the path that an embedded file is extracted to, below the data directory.
    ///
    /// Refuses a path that decides who this agent is or whom it trusts: stored agents, public and
    /// private keys, the keyring, password files, the configuration and the trust store. The
    /// database of stored documents is refused as well, and so is a place outside of the data
    /// directory that a link leads to.
    fn attachment_export_path(&self, path: &str) -> Result<String, JacsError> {
        let export_path = self
            .make_data_directory_path(path)
            .map_err(|e| format!("Invalid embedded export path '{}': {}", path, e))?;
        let data_directory = export_path.strip_suffix(path).unwrap_or_default();
        if self.is_reserved_path(&export_path, data_directory)? {
            warn!(
                event = "attachment_export_refused",
                path = path,
                "Refused to extract an attachment to a reserved path"
            );
            return Err(JacsError::ValidationError(format!(
                "Refusing to extract the attachment '{}': this path is reserved for an agent, a key, a password, the configuration, the trust store or the document database",
                path
            )));
        }
        self.check_export_folder(path, &export_path)?;
        Ok(export_path)
    }

    /// Fails if a link leads the file out of the data directory, unless `JACS_EXTRACT_DIRECTORIES`
    /// names the folder that it leads to.
    fn check_export_folder(&self, path: &str, export_path: &str) -> Result<(), JacsError> {
        // Only the local disk has links.
        let Some(root) = self.storage.root() else {
            return Ok(());
        };
        let data_directory = export_path.strip_suffix(path).unwrap_or_default();
        let Some(folder) = Path::new(export_path).parent() else {
            return Ok(());
        };
        // Writing the file replaces a link with its name, so the folder decides where it goes. The
        // data directory can be a link itself.
        let folder = resolve_links(&root.join(folder));
        let is_allowed = folder.starts_with(resolve_links(&root.join(data_directory)))
            || get_env_var(EXTRACT_DIRECTORIES_VARIABLE, false)?.is_some_and(|allowed| {
                std::env::split_paths(&allowed)
                    .filter(|allowed| allowed.is_absolute())
                    .any(|allowed| folder.starts_with(resolve_links(&allowed)))
            });
        if is_allowed {
            return Ok(());
        }
        warn!(
            event = "attachment_export_refused",
            path = path,
            "Refused to extract an attachment through a link out of the data directory"
        );
        Err(JacsError::ValidationError(format!(
            "Refusing to extract the attachment '{}': a link leads out of the data directory, to '{}'. If this is intended, name that folder in {}",
            path,
            folder.display(),
            EXTRACT_DIRECTORIES_VARIABLE
        )))
    }

    /// Fails if an attachment would change the stored documents or add one without a check of its
    /// signature.
    ///
    /// Other files can lie in the same folder, and a file that is already there stays the same.
    fn check_document_export(
        &self,
        path: &str,
        export_path: &str,
        contents: &str,
    ) -> Result<(), JacsError> {
        let targets = self.locations(Path::new(export_path));
        let is_in = |folder: &str| {
            let folders = self.locations(Path::new(folder));
            targets
                .iter()
                .any(|target| folders.iter().any(|folder| target.is_in(folder)))
        };
        // Documents are stored below the root of the storage and saved below the data directory.
        // Both can be the same folder.
        let saved = format!(
            "{}{DOCUMENTS}",
            export_path.strip_suffix(path).unwrap_or_default()
        );
        let is_folder = [DOCUMENTS, &saved]
            .into_iter()
            .flat_map(|folder| ["archive/unverified", "unverified"].map(|sub| (folder, sub)))
            .flat_map(|(folder, sub)| self.locations(&Path::new(folder).join(sub)))
            .any(|folder| targets.iter().any(|target| folder.is_in(target)));
        let is_stored = is_in(DOCUMENTS);
        let is_document = targets
            .iter()
            .filter_map(|target| target.names.last())
            .any(|name| is_document_file_name(name));
        let is_allowed = if is_folder {
            false
        } else if !is_document || !(is_stored || is_in(&saved)) {
            true
        } else if self.storage.file_exists(export_path, None)? {
            self.storage.get_file(export_path, None)? == decode_embedded_gzip_base64(contents)?
        } else {
            !is_stored || crate::config::store_unverified_documents()
        };
        if is_allowed {
            return Ok(());
        }
        warn!(
            event = "attachment_export_refused",
            path = path,
            "Refused to extract an attachment in place of a stored document"
        );
        Err(JacsError::ValidationError(format!(
            "Refusing to extract the attachment '{}': it would change the stored documents. Load it as a document to store it after its signature is verified, or set JACS_STORE_UNVERIFIED_DOCUMENTS=true to add it unverified",
            path
        )))
    }

    /// Where a path of the storage itself is, and where it leads to, see [`comparable_locations`].
    fn locations(&self, path: &Path) -> [Location; 2] {
        match self.storage.root() {
            Some(root) => comparable_locations(&root.join(path)),
            None => comparable_locations(path),
        }
    }

    /// True if a file at `path` could replace an identity, a key, a password, the configuration,
    /// trust data or the document database.
    ///
    /// Another spelling of such a path and a link to it count as well.
    fn is_reserved_path(&self, path: &str, data_directory: &str) -> Result<bool, JacsError> {
        let locations = |path: &Path| self.locations(path);
        let targets = locations(Path::new(path));
        let [_, data] = locations(Path::new(data_directory));
        // The target is in the reserved folder, or it would take the place of that folder.
        let hits = |target: &Location, reserved: &Location| {
            // Around the data directory, a reserved folder reaches up to the data directory.
            let in_data = data.is_in(reserved) && !reserved.is_in(&data) && target.is_in(&data);
            !in_data && (target.is_in(reserved) || reserved.is_in(target))
        };

        let mut reserved = vec![
            PathBuf::from(format!("{data_directory}agent")),
            PathBuf::from(format!("{data_directory}public_keys")),
            std::path::absolute(crate::paths::trust_store_dir())?,
            // The two files that the password of the private key is read from.
            std::path::absolute("jacs_keys/.jacs_password")?,
        ];
        // SQLite keeps recent writes in files beside the database.
        reserved.extend(["", "-journal", "-wal", "-shm"].map(|suffix| {
            let mut database =
                crate::document::sqlite_database_path(Path::new(data_directory)).into_os_string();
            database.push(suffix);
            PathBuf::from(database)
        }));
        if let Some(password_file) = get_env_var("JACS_PASSWORD_FILE", false)?
            && !password_file.trim().is_empty()
        {
            reserved.push(std::path::absolute(password_file.trim())?);
        }
        if let Some(config) = &self.config {
            reserved.extend(config.source_path().map(Path::to_path_buf));
            // The configuration that is loaded when nobody names another one.
            reserved.push(config.resolve_config_relative_path("jacs.config.json")?);
        }
        let is_reserved = reserved
            .iter()
            .flat_map(|path| locations(path))
            .any(|reserved| targets.iter().any(|target| hits(target, &reserved)));
        let Some(paths) = self.key_paths() else {
            return Ok(is_reserved);
        };
        Ok(is_reserved
            || locations(Path::new(&paths.key_directory))
                .iter()
                .any(|keys| {
                    // Other files can lie beside the keys if the data directory is the key
                    // directory or lies in it. Only the names of key files are reserved then.
                    let shared = data.is_in(keys);
                    targets.iter().any(|target| {
                        let is_key_file = |names: &[String]| {
                            let name = names.first();
                            name.is_none_or(|name| is_key_file_name(name, paths))
                        };
                        hits(target, keys)
                            && (!shared
                                || !target.is_in(keys)
                                || target.names_below(keys).any(is_key_file))
                    })
                }))
    }
}

/// A document that an agent has loaded, so that its key means this one.
#[derive(Debug)]
pub(crate) struct LoadedDocument {
    document: JACSDocument,
    /// Another copy that was already stored under the key at that time.
    other_copy: Option<Value>,
}

/// What [`Agent::keep_checked_document`] did with a given document.
#[derive(Debug)]
pub(crate) enum Kept {
    /// It is stored.
    Stored,
    /// It is kept apart, because its signature is not verified.
    Unverified,
    /// A copy with the same signed content stays stored, with other sections beside it.
    OtherCopy,
    /// Another document stays stored. Says why.
    Other(String),
}

/// True if two documents differ only in what their signature does not cover.
fn has_same_signed_content(one: &Value, other: &Value) -> bool {
    let signed_content = |document: &Value| {
        let name = DOCUMENT_AGENT_SIGNATURE_FIELDNAME;
        let fields = extract_signature_fields(document, name)?;
        // Without a version, a signature does not cover what it says about itself.
        let no_metadata = json!({});
        let metadata = match document[name].get(SIGNATURE_CONTENT_VERSION_FIELDNAME) {
            Some(_) => &document[name],
            None => &no_metadata,
        };
        build_signature_content_v2(document, fields, name, metadata).ok()
    };
    signed_content(one).is_some_and(|content| signed_content(other) == Some(content))
}

/// Compare two Agreement v1 copies ignoring `jacsSha256` and `jacsAgreement.signatures`.
/// Returns `(same_body, superset_of_multiset, strictly_more_signatures)`.
fn agreement_signatures_relation(copy: &Value, base: &Value) -> Option<(bool, bool, bool)> {
    let split = |document: &Value| {
        let mut rest = document.clone();
        rest.as_object_mut()?.remove(SHA256_FIELDNAME);
        let agreement = rest.get_mut(AGENT_AGREEMENT_FIELDNAME)?.as_object_mut()?;
        let signatures = match agreement.remove("signatures") {
            Some(Value::Array(sigs)) => sigs,
            Some(_) => return None,
            None => Vec::new(),
        };
        Some((rest, signatures))
    };
    let (copy_body, copy_sigs) = split(copy)?;
    let (base_body, base_sigs) = split(base)?;
    if copy_body != base_body {
        return Some((false, false, false));
    }
    // Multiset containment: every entry in `base_sigs` must appear in `copy_sigs`
    // with at least the same multiplicity so reducing duplicates or reordering alone
    // never counts as adding signatures.
    let mut remaining = copy_sigs.clone();
    for entry in &base_sigs {
        let pos = remaining.iter().position(|candidate| candidate == entry)?;
        remaining.swap_remove(pos);
    }
    Some((true, true, !remaining.is_empty()))
}

/// True if a copy of an Agreement v1 has a valid `jacsSha256`, strictly more signatures than
/// `loaded` (preserving multiset containment of all signatures in `loaded`), and says the same
/// in everything else.
fn has_signatures_and_content_of(copy: &Value, loaded: &Value) -> bool {
    let valid_checksum = copy
        .get(SHA256_FIELDNAME)
        .and_then(Value::as_str)
        .is_some_and(|claimed| document_hash(copy).is_ok_and(|computed| computed == claimed));
    if !valid_checksum {
        return false;
    }
    matches!(
        agreement_signatures_relation(copy, loaded),
        Some((true, true, true))
    )
}

/// True if `candidate` shares the Agreement v1 body of `other` (ignoring `jacsSha256` and
/// `jacsAgreement.signatures`).
fn has_same_agreement_body(candidate: &Value, other: &Value) -> bool {
    let body = |document: &Value| {
        let mut rest = document.clone();
        rest.as_object_mut()?.remove(SHA256_FIELDNAME);
        rest.get_mut(AGENT_AGREEMENT_FIELDNAME)?
            .as_object_mut()?
            .remove("signatures");
        Some(rest)
    };
    body(candidate).is_some_and(|b| body(other) == Some(b))
}

/// True for the names that files have in a key directory, archived keys included.
fn is_key_file_name(name: &str, paths: &KeyPaths) -> bool {
    let first_part = |name: &str| {
        let name = name.to_lowercase();
        let name = name.trim_start_matches('.');
        name.split('.').next().unwrap_or(name).to_string()
    };
    name.starts_with("jacs.")
        || name.starts_with(".jacs")
        || first_part(name) == first_part(&paths.private_key_filename)
        || first_part(name) == first_part(&paths.public_key_filename)
}

/// A place in the file system that can be compared with others.
#[derive(Debug)]
struct Location {
    /// The parts of its absolute path, in a form in which two names are equal if a file system can
    /// treat them as equal.
    names: Vec<String>,
    /// For each part, the folder that the path leads to up to there, if it exists.
    ///
    /// One folder can have several paths without a link between them: macOS has `/private` also as
    /// `/System/Volumes/Data/private` and `/.nofollow/private`, and Linux can mount a folder twice.
    folders: Vec<Option<FolderId>>,
}

/// What a folder is known by to the system: its device and its number there.
type FolderId = (u64, u64);

impl Location {
    fn new(path: &Path) -> Self {
        let mut so_far = PathBuf::new();
        let (names, folders) = path
            .components()
            .filter(|part| *part != Component::CurDir)
            .map(|part| {
                so_far.push(part);
                let name: String = part.as_os_str().to_string_lossy().nfkc().collect();
                // Windows ignores dots and spaces at the end of a name.
                let name = name.trim_end_matches(['.', ' ']).to_lowercase();
                (name, folder_id(&so_far))
            })
            .unzip();
        Self { names, folders }
    }

    fn is_in(&self, folder: &Self) -> bool {
        self.names_below(folder).next().is_some()
    }

    /// The names that lead from `folder` to this place, for each way in which it is in that folder.
    /// They are empty for the folder itself.
    fn names_below<'a>(&'a self, folder: &'a Self) -> impl Iterator<Item = &'a [String]> {
        // Names are all there is for the part of a path that does not exist yet.
        let existing = folder.folders.iter().rposition(Option::is_some);
        let same_folder = existing.into_iter().flat_map(move |last| {
            let missing = &folder.names[last + 1..];
            let folders = self.folders.iter().enumerate();
            folders
                .filter(move |(_, id)| **id == folder.folders[last])
                .filter_map(move |(end, _)| self.names[end + 1..].strip_prefix(missing))
        });
        self.names
            .strip_prefix(folder.names.as_slice())
            .into_iter()
            .chain(same_folder)
    }
}

#[cfg(unix)]
fn folder_id(path: &Path) -> Option<FolderId> {
    use std::os::unix::fs::MetadataExt;

    let folder = path.metadata().ok().filter(std::fs::Metadata::is_dir)?;
    // Some network file systems do not number their folders.
    (folder.ino() != 0).then(|| (folder.dev(), folder.ino()))
}

/// Windows has one full path for a folder, and `canonicalize` finds it.
#[cfg(not(unix))]
fn folder_id(_path: &Path) -> Option<FolderId> {
    None
}

/// Where `path` itself is, and where it leads to if it is a link.
fn comparable_locations(path: &Path) -> [Location; 2] {
    let itself = match (path.parent(), path.file_name()) {
        (Some(folder), Some(name)) => resolve_links(folder).join(name),
        _ => path.to_path_buf(),
    };
    [itself, resolve_links(path)].map(|path| Location::new(&path))
}

/// Where `path` leads to, as an absolute path. A part of it, or of a link in it, need not exist yet.
fn resolve_links(path: &Path) -> PathBuf {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    let path = follow_links(&path);
    // The names of what exists, as the file system writes them.
    path.ancestors()
        .find_map(|existing| {
            let resolved = existing.canonicalize().ok()?;
            Some(resolved.join(path.strip_prefix(existing).ok()?))
        })
        .unwrap_or(path)
}

/// Follows the links in an absolute path, also a link to a place that does not exist yet.
fn follow_links(path: &Path) -> PathBuf {
    // Operating systems give up after about as many links.
    let mut links_left = 40;
    let mut resolved = PathBuf::new();
    let parts = |path: &Path| -> Vec<PathBuf> {
        let parts = path.components().rev();
        parts.map(|part| PathBuf::from(part.as_os_str())).collect()
    };
    let mut rest = parts(path);
    while let Some(part) = rest.pop() {
        if part == Path::new("..") {
            resolved.pop();
            continue;
        }
        if part == Path::new(".") {
            continue;
        }
        // An absolute part starts anew.
        resolved.push(part);
        if links_left > 0
            && let Ok(target) = std::fs::read_link(&resolved)
        {
            links_left -= 1;
            resolved.pop();
            rest.extend(parts(&target));
        }
    }
    resolved
}

/// True for the name that a stored document has: `{id}:{version}.json`.
fn is_document_file_name(name: &str) -> bool {
    // Windows files cannot have a colon in their name, and get this in its place.
    let has_separator = name.contains(':') || (cfg!(windows) && name.contains("%3a"));
    has_separator && name.ends_with(".json")
}

impl DocumentTraits for Agent {
    // todo change this to use stored documents only
    fn validate_document_with_custom_schema(
        &self,
        schema_path: &str,
        json: &Value,
    ) -> Result<(), String> {
        let schemas = self
            .document_schemas
            .lock()
            .map_err(|e| format!("Failed to acquire schema lock: {}", e))?;
        let validator = schemas.get(schema_path).ok_or_else(|| {
            format!(
                "Validator not found for schema path: '{}'. Ensure the schema is registered.",
                schema_path
            )
        })?;

        let validation_result = validator.validate(json);
        validation_result.map_err(|error| {
            let doc_id = json.get("jacsId").and_then(|v| v.as_str()).unwrap_or("<unknown>");
            let doc_type = json.get("jacsType").and_then(|v| v.as_str()).unwrap_or("<unknown>");
            format!(
                "Custom schema validation failed for document '{}' (type: '{}') against schema '{}': {}",
                doc_id, doc_type, schema_path, error
            )
        })?;

        Ok(())
    }

    fn create_file_json(
        &mut self,
        filepath: &str,
        embed: bool,
    ) -> Result<serde_json::Value, JacsError> {
        // Get the file contents as base64
        let base64_contents = self.fs_get_document_content(filepath.to_string())?;

        let file = Path::new(filepath);
        let recorded_path = if file.is_absolute() {
            self.recorded_attachment_path(file, file)
        } else {
            filepath.to_string()
        };

        Ok(file_json(file, &recorded_path, base64_contents, embed))
    }

    fn verify_document_files(&mut self, document: &Value) -> Result<(), JacsError> {
        // Check if the "files" field exists
        if let Some(files_array) = document.get("jacsFiles").and_then(|files| files.as_array()) {
            // Iterate over each file object
            for file_obj in files_array {
                let expected_hash = file_obj
                    .get("sha256")
                    .and_then(|hash| hash.as_str())
                    .ok_or("Missing SHA256 hash")?;

                let base64_contents = if file_obj
                    .get("embed")
                    .and_then(|embed| embed.as_bool())
                    .unwrap_or(false)
                {
                    file_obj
                        .get("contents")
                        .and_then(|contents| contents.as_str())
                        .ok_or("Embedded file is missing contents")?
                        .to_string()
                } else {
                    // Treat document-provided paths as data-directory-relative keys only.
                    let file_path = file_obj
                        .get("path")
                        .and_then(|path| path.as_str())
                        .ok_or("Missing file path")?;
                    let resolved_path = self
                        .make_data_directory_path(file_path)
                        .map_err(|e| format!("Invalid jacsFiles path '{}': {}", file_path, e))?;
                    self.fs_get_document_content(resolved_path)?
                };

                // Calculate the SHA256 hash of the loaded contents
                let actual_hash = hash_bytes(base64_contents.as_bytes());

                // Compare the actual hash with the expected hash
                if actual_hash != expected_hash {
                    return Err(JacsError::HashMismatch {
                        expected: expected_hash.to_string(),
                        got: actual_hash,
                    });
                }
            }
        }

        Ok(())
    }

    /// create an document, and provde id and version as a result
    /// filepaths:
    fn create_document_and_load(
        &mut self,
        json: &str,
        attachments: Option<Vec<String>>,
        embed: Option<bool>,
    ) -> Result<JACSDocument, JacsError> {
        let mut instance = self.schema.create(json)?;

        if let Some(attachment_list) = attachments {
            let mut files_array: Vec<Value> = Vec::new();

            for attachment_path in &attachment_list {
                files_array.extend(self.attach(attachment_path, embed.unwrap_or(false))?);
            }

            // Create a new "files" field in the document
            let instance_map = instance.as_object_mut()
                .ok_or("Invalid document structure: expected a JSON object but got a different type. \
                    Ensure your document JSON is a valid object (starts with '{' and ends with '}').")?;
            instance_map.insert("jacsFiles".to_string(), Value::Array(files_array));
        }

        state_media_signature(&mut instance, false);
        // sign document
        instance[DOCUMENT_AGENT_SIGNATURE_FIELDNAME] =
            self.signing_procedure(&instance, None, DOCUMENT_AGENT_SIGNATURE_FIELDNAME)?;
        // hash document
        let document_hash = self.hash_doc(&instance)?;
        instance[SHA256_FIELDNAME] = json!(document_hash.to_string());
        self.store_jacs_document(&instance)
    }

    fn load_document(&mut self, document_string: &str) -> Result<JACSDocument, JacsError> {
        let document = self.load_given_document(document_string)?;
        self.remember_document(document.clone());
        Ok(document)
    }

    fn load_all(
        &mut self,
        store: bool,
        load_only_recent: bool,
    ) -> Result<Vec<JACSDocument>, Vec<JacsError>> {
        let mut errors: Vec<JacsError> = Vec::new();
        let mut documents: Vec<JACSDocument> = Vec::new();
        let mut doc_strings = self.fs_docs_load_all()?;
        let mut most_recent_docs = HashMap::new();
        // iterate over doc_strings,
        // convert to Json Value and extract the jacsId, jacsVersion, and jacsVersionDate keys.
        // create a data structure that only keeps the max jacsVersionDate (which needs to be converted to int64 from datetime string)
        // for each jacsId check if it is the most recent version
        // keep only the most recent version  this in a create a new docstrings vector of strings
        if load_only_recent {
            for doc_string in &doc_strings {
                if let Ok(doc) = serde_json::from_str::<Value>(doc_string)
                    && let (Some(jacs_id), Some(jacs_version_date)) =
                        (doc["jacsId"].as_str(), doc["jacsVersionDate"].as_str())
                {
                    // Convert jacsVersionDate to timestamp (i64)
                    let timestamp = time_utils::parse_rfc3339_to_timestamp(jacs_version_date)
                        .unwrap_or_else(|e| {
                            println!("Failed to parse timestamp: {}", e);
                            time_utils::now_timestamp()
                        });

                    let entry = most_recent_docs
                        .entry(jacs_id.to_string())
                        .or_insert_with(|| (timestamp, doc_string));
                    if timestamp > entry.0 {
                        *entry = (timestamp, doc_string);
                    }
                }
            }
            doc_strings = most_recent_docs
                .values()
                .map(|&(_, doc)| doc.clone())
                .collect();
        }

        let mut conflict_errors = Vec::new();
        for doc_string in doc_strings {
            match self.take_in_document(&doc_string) {
                Ok(document) if store => documents.push(document),
                Ok(_) => {}
                Err(e @ JacsError::DocumentError(_)) if e.to_string().contains("differs from") => {
                    conflict_errors.push(e);
                }
                Err(e) => errors.push(e),
            }
        }
        if !errors.is_empty() {
            error!("errors loading documents {:?}", errors);
        }
        if !conflict_errors.is_empty() {
            error!(
                "document conflicts while loading all documents: {:?}",
                conflict_errors
            );
            return Err(conflict_errors);
        }
        Ok(documents)
    }

    fn hash_doc(&self, doc: &Value) -> Result<String, JacsError> {
        document_hash(doc)
    }

    fn store_jacs_document(&mut self, value: &Value) -> Result<JACSDocument, JacsError> {
        let doc = JACSDocument::from_value(value.clone())?;
        let key = doc.getkey();

        // Atomically insert into primary storage only if absent. Only remember `doc`
        // when this call actually stored it; duplicate calls leave the existing
        // immutable version intact and must not replace what `key` names.
        let inserted = self.storage.store_document_if_absent(&doc)?;
        if self.has_loaded(&key) && inserted {
            self.remember_document(doc.clone());
        }

        Ok(doc)
    }

    fn get_document(&self, document_key: &str) -> Result<JACSDocument, JacsError> {
        // Read the document together with whether it came from primary storage,
        // eliminating primary-vs-unverified TOCTOU.
        let (found, is_primary) = self.storage.get_document_with_source(document_key)?;
        let Some(loaded) = &self.last_loaded else {
            return Ok(found);
        };
        let given = &loaded.document;
        if given.getkey() != document_key || found.value == given.value {
            return Ok(found);
        }
        // Another agent can use the same storage.
        if is_primary {
            if !has_same_signed_content(&found.value, &given.value)
                && canonicalize_json(&found.value)? != canonicalize_json(&given.value)?
            {
                return Err(JacsError::DocumentError(format!(
                    "Another document was stored as {document_key} after this agent loaded one \
                     with this id and version. Load the document that is meant again"
                )));
            }
            // Only strictly added signatures can make the stored copy supersede the loaded one.
            // A copy that was already present (`other_copy`), or a copy that drops any signature
            // from `other_copy` (even while adding another), must not stand in the way.
            let preserves_previous_copy = match loaded.other_copy.as_ref() {
                None => true,
                Some(prev) if prev == &found.value => false,
                Some(prev) if has_same_agreement_body(&found.value, prev) => {
                    has_signatures_and_content_of(&found.value, prev)
                }
                Some(_) => true,
            };
            if preserves_previous_copy && has_signatures_and_content_of(&found.value, &given.value)
            {
                return Ok(found);
            }
        }
        Ok(given.clone())
    }

    fn remove_document(&mut self, document_key: &str) -> Result<JACSDocument, JacsError> {
        // Use storage to remove and archive the document before clearing `last_loaded`.
        let removed = self.storage.remove_document(document_key)?;
        if self.has_loaded(document_key) {
            self.last_loaded = None;
        }
        Ok(removed)
    }

    // used to see if key is already in index
    fn get_document_keys(&mut self) -> Vec<String> {
        // Use storage to list all document keys
        self.storage
            .list_documents("")
            .unwrap_or_else(|_| Vec::new())
    }

    /// pass in modified doc
    /// the original document needs to be marked as obsolete
    /// but this means not a deletion, but a move of the file
    fn update_document(
        &mut self,
        document_key: &str,
        new_document_string: &str,
        attachments: Option<Vec<String>>,
        embed: Option<bool>,
    ) -> Result<JACSDocument, JacsError> {
        // check that old document is found
        let original_document = self.get_document(document_key)?;
        self.update_given_document(&original_document, new_document_string, attachments, embed)
    }

    fn archive_old_version(&mut self, original_document: &JACSDocument) -> Result<(), JacsError> {
        self.remove_document(&original_document.getkey())?;
        Ok(())
    }

    /// copys document without modifications
    fn copy_document(&mut self, document_key: &str) -> Result<JACSDocument, JacsError> {
        let original_document = self.get_document(document_key)?;
        let mut value = original_document.value;
        let new_version = Uuid::new_v4().to_string();
        let last_version = &value["jacsVersion"];
        let versioncreated = time_utils::now_rfc3339();

        value["jacsPreviousVersion"] = last_version.clone();
        value["jacsVersion"] = json!(new_version.to_string());
        value["jacsVersionDate"] = json!(versioncreated.to_string());
        // sign new version
        value[DOCUMENT_AGENT_SIGNATURE_FIELDNAME] =
            self.signing_procedure(&value, None, DOCUMENT_AGENT_SIGNATURE_FIELDNAME)?;
        // hash new version
        let document_hash = self.hash_doc(&value)?;
        value[SHA256_FIELDNAME] = json!(document_hash.to_string());
        self.store_jacs_document(&value)
    }

    fn save_document(
        &mut self,
        document_key: &str,
        output_filename: Option<String>,
        export_embedded: Option<bool>,
        extract_only: Option<bool>,
    ) -> Result<(), JacsError> {
        let document = self.get_document(document_key)?;
        self.save_given_document(&document, output_filename, export_embedded, extract_only)
    }

    fn verify_external_document_signature(&mut self, document_key: &str) -> Result<(), JacsError> {
        let document = self.get_document(document_key)?;
        self.verify_external_document_signature_value(document.getvalue())?;
        // It may have been kept apart until the key of its signer was known.
        self.keep_checked_document(&document, Ok(()))?;
        Ok(())
    }

    fn verify_external_document_signature_value(
        &mut self,
        json_value: &Value,
    ) -> Result<(), JacsError> {
        let key = crate::key_resolution::resolve_document_key(self, json_value)?;
        self.verify_document_signature_value(
            json_value,
            Some(&DOCUMENT_AGENT_SIGNATURE_FIELDNAME.to_string()),
            None,
            Some(key.public_key),
            Some(key.algorithm),
        )
    }

    fn get_document_signature_agent_id(&mut self, document_key: &str) -> Result<String, JacsError> {
        let document = self.get_document(document_key)?;
        let json_value = document.getvalue();
        let signature_key_from = &DOCUMENT_AGENT_SIGNATURE_FIELDNAME.to_string();
        let angent_id: String = json_value[signature_key_from]["agentID"]
            .as_str()
            .unwrap_or("")
            .trim_matches('"')
            .to_string();

        let angent_version: String = json_value[signature_key_from]["agentVersion"]
            .as_str()
            .unwrap_or("")
            .trim_matches('"')
            .to_string();

        let agent_id_version = format!("{}:{}", angent_id, angent_version);
        Ok(agent_id_version)
    }

    fn get_document_signature_date(&mut self, document_key: &str) -> Result<String, JacsError> {
        let document = self.get_document(document_key)?;
        let json_value = document.getvalue();
        let signature_key_from = &DOCUMENT_AGENT_SIGNATURE_FIELDNAME.to_string();
        let date: String = json_value[signature_key_from]["date"]
            .as_str()
            .unwrap_or("")
            .trim_matches('"')
            .to_string();
        Ok(date)
    }

    fn verify_document_signature(
        &mut self,
        document_key: &str,
        signature_key_from: Option<&str>,
        fields: Option<&[String]>,
        public_key: Option<Vec<u8>>,
        public_key_enc_type: Option<String>,
    ) -> Result<(), JacsError> {
        let document = self.get_document(document_key)?;
        self.verify_document_signature_value(
            document.getvalue(),
            signature_key_from,
            fields,
            public_key,
            public_key_enc_type,
        )
    }

    fn verify_document_signature_value(
        &mut self,
        document_value: &Value,
        signature_key_from: Option<&str>,
        fields: Option<&[String]>,
        public_key: Option<Vec<u8>>,
        public_key_enc_type: Option<String>,
    ) -> Result<(), JacsError> {
        self.verify_document_files(document_value)?;
        // this is innefficient since I generate a whole document
        let used_public_key = match public_key {
            Some(public_key) => public_key,
            None => self.get_public_key()?,
        };

        let binding = &DOCUMENT_AGENT_SIGNATURE_FIELDNAME.to_string();
        let signature_key_from_final = match signature_key_from {
            Some(signature_key_from) => signature_key_from,
            None => binding,
        };

        let result = self.signature_verification_procedure(
            document_value,
            fields,
            signature_key_from_final,
            used_public_key,
            public_key_enc_type,
            None,
            None,
        );
        match result {
            Ok(_) => Ok(()),
            Err(err) => {
                warn!(event = "document_verification_failed", error = %err, "Supplied document signature verification failed");
                Err(err)
            }
        }
    }

    fn parse_attachement_arg(&mut self, attachments: Option<&str>) -> Option<Vec<String>> {
        let path = attachments?;
        if let Some(stored) = self.stored_attachments(path) {
            return Some(stored);
        }
        match self.local_attachments(path) {
            Ok((_, files)) if files.is_empty() => None,
            // The call that signs the document reads the path from the local disk, or fails.
            _ => Some(vec![path.to_string()]),
        }
    }

    /// Function to diff two JSON strings and print the differences.
    fn diff_json_strings(&self, json1: &str, json2: &str) -> Result<(String, String), JacsError> {
        let diff = TextDiff::from_lines(json1, json2);
        let mut same = String::new();
        let mut diffs = String::new();

        for change in diff.iter_all_changes() {
            let value = change.value();
            match change.tag() {
                ChangeTag::Equal => same.push_str(format!(" {}", value).as_str()),
                ChangeTag::Insert => diffs.push_str(format!("+{}", value).as_str()),
                ChangeTag::Delete => diffs.push_str(format!("-{}", value).as_str()),
            }
        }

        Ok((same, diffs))
    }

    fn diff_strings(&self, string_one: &str, string_two: &str) -> (String, String, String) {
        let diff = TextDiff::from_words(string_one, string_two);
        let mut same = String::new();
        let mut add = String::new();
        let mut rem = String::new();

        for change in diff.iter_all_changes() {
            let value = change.value();
            match change.tag() {
                ChangeTag::Equal => same.push_str(value),
                ChangeTag::Insert => add.push_str(value),
                ChangeTag::Delete => rem.push_str(value),
            }
        }

        (same, add, rem)
    }

    fn create_documents_batch(
        &mut self,
        documents: &[&str],
    ) -> Result<Vec<JACSDocument>, JacsError> {
        use tracing::info;

        if documents.is_empty() {
            return Ok(Vec::new());
        }

        info!(batch_size = documents.len(), "Creating batch of documents");

        let mut results = Vec::with_capacity(documents.len());

        for (index, json) in documents.iter().enumerate() {
            // Validate and create the document structure
            let mut instance = self.schema.create(json)?;

            state_media_signature(&mut instance, false);
            // Sign the document
            instance[DOCUMENT_AGENT_SIGNATURE_FIELDNAME] =
                self.signing_procedure(&instance, None, DOCUMENT_AGENT_SIGNATURE_FIELDNAME)?;

            // Hash the document
            let document_hash = self.hash_doc(&instance)?;
            instance[SHA256_FIELDNAME] = json!(document_hash.to_string());

            // Store and collect the result
            let doc = self.store_jacs_document(&instance)?;
            results.push(doc);

            tracing::trace!(batch_index = index, "Batch document created");
        }

        info!(
            batch_size = documents.len(),
            "Batch document creation completed successfully"
        );

        Ok(results)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::GzEncoder;
    use std::io::Write;

    fn gzip_base64(input: &[u8]) -> String {
        let mut encoder = GzEncoder::new(Vec::new(), Compression::default());
        encoder.write_all(input).expect("gzip write");
        let compressed = encoder.finish().expect("gzip finish");
        STANDARD.encode(compressed)
    }

    #[test]
    fn a_folder_is_the_same_one_by_each_of_its_paths() {
        let location = |names: &[&str], folders: &[u64]| Location {
            names: names.iter().map(|name| name.to_string()).collect(),
            folders: (0..names.len())
                .map(|part| folders.get(part).map(|number| (1, *number)))
                .collect(),
        };
        // `/data` is also `/second/data`. The key directory in it does not exist yet.
        let keys = location(&["/", "data", "keys"], &[1, 2]);
        let key = location(&["/", "second", "data", "keys", "key.pem"], &[1, 3, 2]);
        let below: Vec<_> = key.names_below(&keys).collect();
        assert_eq!(below, [["key.pem"]]);
        assert!(!keys.is_in(&key));
        let data = location(&["/", "second", "data"], &[1, 3, 2]);
        assert!(keys.is_in(&data));
        assert!(data.is_in(&location(&["/", "data"], &[1, 2])));

        // Another folder with these names, and another name in the same folder.
        let other = location(&["/", "second", "data", "keys"], &[1, 3, 4]);
        assert!(!other.is_in(&keys));
        let other = location(&["/", "second", "data", "keys.txt"], &[1, 3, 2]);
        assert!(!other.is_in(&keys));
    }

    #[test]
    fn an_attached_folder_does_not_reveal_where_it_is() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        for file in ["files/a/note.txt", "data/reports/note.txt"] {
            let file = root.join(file);
            std::fs::create_dir_all(file.parent().expect("parent")).expect("folder");
            std::fs::write(file, "note").expect("file");
        }
        let mut agent = Agent::ephemeral("ring-Ed25519").expect("agent");
        agent.config = Some(
            crate::config::Config::builder()
                .data_directory(&root.join("data").to_string_lossy())
                .build(),
        );
        // A data directory outside the folder of the configuration gives a storage root of "/".
        agent.set_storage(MultiStorage::_new("fs".to_string(), "/".into()).expect("storage"));

        for (folder, recorded) in [
            ("files", "files/a/note.txt"),
            ("data/reports", "reports/note.txt"),
        ] {
            let folder = root.join(folder);
            for embed in [false, true] {
                let entries = agent
                    .attach(&folder.to_string_lossy(), embed)
                    .expect("attach folder");
                assert_eq!(entries.len(), 1);
                assert_eq!(entries[0]["path"], recorded);
            }
        }
    }

    #[test]
    fn extraction_protects_the_configuration_and_the_keys_in_the_data_directory() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let path = |name: &str| root.join(name).to_string_lossy().into_owned();
        std::fs::create_dir(root.join("keys")).expect("key folder");
        let mut config = crate::config::Config::builder()
            .data_directory(&path(""))
            .key_directory(&path("keys"))
            .build();
        config.set_config_dir(Some(root.clone()));
        config.set_source_path(Some(root.join("other.config.json")));
        let mut agent = Agent::ephemeral("ring-Ed25519").expect("agent");
        agent.config = Some(config);
        agent.set_key_paths(KeyPaths {
            key_directory: path("keys"),
            private_key_filename: "a.private.pem.enc".to_string(),
            public_key_filename: "a.public.pem".to_string(),
        });
        agent.set_storage(MultiStorage::_new("fs".to_string(), "/".into()).expect("storage"));

        for reserved in [
            "jacs.config.json",
            "JACS.config.json",
            "other.config.json",
            "other.config.json/nested",
            "keys",
            "keys/a.private.pem.enc",
            "Keys/a.public.pem",
            "keys/jacs.keyring.json",
            "keys/new.txt",
            "agent/new.json",
            "public_keys/new.pem",
        ] {
            assert!(
                agent.attachment_export_path(reserved).is_err(),
                "{reserved}"
            );
        }
        for allowed in ["report.txt", "keys.txt", "notes/keys/a.public.pem"] {
            assert!(agent.attachment_export_path(allowed).is_ok(), "{allowed}");
        }
    }

    #[test]
    #[serial_test::serial(jacs_env)]
    fn extraction_protects_the_password_files_and_the_document_database() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        let agent_with_data_in = |data: &Path| {
            let mut agent = Agent::ephemeral("ring-Ed25519").expect("agent");
            agent.config = Some(
                crate::config::Config::builder()
                    .data_directory(&data.to_string_lossy())
                    .build(),
            );
            agent.set_storage(MultiStorage::_new("fs".to_string(), "/".into()).expect("storage"));
            agent
        };

        // The file does not exist, so that no other test reads a password from it.
        let password_file = root.join("secrets/password");
        crate::storage::jenv::set_env_var("JACS_PASSWORD_FILE", &password_file.to_string_lossy())
            .expect("set password file");
        let agent = agent_with_data_in(&root);
        let named_file = ["secrets/password", "Secrets/PASSWORD", "secrets"]
            .map(|path| (path, agent.attachment_export_path(path).is_err()));
        let beside_it = agent.attachment_export_path("secrets/note.txt").is_ok();
        crate::storage::jenv::clear_env_var("JACS_PASSWORD_FILE").expect("clear password file");
        assert_eq!(
            named_file.map(|(_, refused)| refused),
            [true; 3],
            "{named_file:?}"
        );
        assert!(beside_it);

        for database in ["jacs_documents.sqlite3", "jacs_documents.sqlite3-wal"] {
            assert!(
                agent.attachment_export_path(database).is_err(),
                "{database}"
            );
        }
        assert!(agent.attachment_export_path("secrets/password").is_ok());

        let current = std::env::current_dir().expect("current folder");
        let agent = agent_with_data_in(&current);
        assert!(
            agent
                .attachment_export_path("jacs_keys/.jacs_password")
                .is_err()
        );
        assert!(agent.attachment_export_path("jacs_keys.txt").is_ok());
    }

    #[test]
    #[serial_test::serial(jacs_env)]
    fn extraction_protects_reserved_paths_without_a_folder_for_the_storage() {
        // A relative data directory that does not exist, in a storage without a root.
        let mut agent = Agent::ephemeral("ring-Ed25519").expect("agent");
        agent.config = Some(
            crate::config::Config::builder()
                .data_directory("no-such-folder/data")
                .build(),
        );
        assert!(agent.storage.root().is_none());
        let password_file = std::path::absolute("no-such-folder/data/secrets/password")
            .expect("absolute path")
            .to_string_lossy()
            .into_owned();
        crate::storage::jenv::set_env_var("JACS_PASSWORD_FILE", &password_file)
            .expect("set password file");
        let refused = agent.attachment_export_path("secrets/password").is_err();
        crate::storage::jenv::clear_env_var("JACS_PASSWORD_FILE").expect("clear password file");
        assert!(refused);
        assert!(agent.attachment_export_path("secrets/password").is_ok());
    }

    #[test]
    #[serial_test::serial(jacs_env)]
    fn extraction_does_not_change_the_stored_documents() {
        let temp = tempfile::tempdir().expect("temp dir");
        let root = temp.path().canonicalize().expect("canonical temp dir");
        for folder in [
            "one/documents",
            "two/data/documents",
            "three/store/documents",
        ] {
            std::fs::create_dir_all(root.join(folder)).expect("create folder");
            std::fs::write(root.join(folder).join("old:1.json"), "stored").expect("write file");
        }
        // Whether an attachment with this path and these contents can be extracted.
        let can_extract = |storage: &str, data: &str, path: &str, contents: &[u8]| {
            let mut agent = Agent::ephemeral("ring-Ed25519").expect("agent");
            agent.config = Some(
                crate::config::Config::builder()
                    .data_directory(data)
                    .build(),
            );
            let storage = MultiStorage::_new("fs".to_string(), root.join(storage));
            agent.set_storage(storage.expect("storage"));
            let export_path = agent.attachment_export_path(path).expect(path);
            agent
                .check_document_export(path, &export_path, &gzip_base64(contents))
                .is_ok()
        };

        let around = root.join("three").to_string_lossy().into_owned();
        for (storage, data, path, expected) in [
            // Documents are stored in the data directory.
            ("one", ".", "documents/old:1.json", false),
            ("one", ".", "documents/new:1.json", false),
            ("one", ".", "Documents/NEW:1.JSON", false),
            ("one", ".", "documents/archive/new:1.json", false),
            ("one", ".", "documents/unverified/new:1.json", false),
            ("one", ".", "documents/archive", false),
            ("one", ".", "documents/unverified", false),
            ("one", ".", "documents", false),
            ("one", ".", "documents/report.pdf", true),
            ("one", ".", "documents/archive/data.json", true),
            ("one", ".", "notes/new:1.json", true),
            // They are stored beside it, and copies are saved in it.
            ("two", "data", "documents/old:1.json", false),
            ("two", "data", "documents/new:1.json", true),
            ("two", "data", "documents/report.pdf", true),
            // They are stored in a folder below it.
            ("three/store", &around, "store/documents/old:1.json", false),
            ("three/store", &around, "store/documents/new:1.json", false),
            ("three/store", &around, "store", false),
            ("three/store", &around, "documents/new:1.json", true),
        ] {
            let result = can_extract(storage, data, path, b"other");
            assert_eq!(result, expected, "{storage} {data} {path}");
        }
        // Nothing changes.
        assert!(can_extract("one", ".", "documents/old:1.json", b"stored"));
        assert!(can_extract(
            "two",
            "two/data",
            "documents/old:1.json",
            b"stored"
        ));

        let switch = "JACS_STORE_UNVERIFIED_DOCUMENTS";
        crate::storage::jenv::set_env_var(switch, "true").expect("set");
        let results = ["documents/new:1.json", "documents/old:1.json"]
            .map(|path| can_extract("one", ".", path, b"other"));
        crate::storage::jenv::clear_env_var(switch).expect("clear");
        assert_eq!(results, [true, false]);
    }

    #[test]
    fn decode_embedded_gzip_base64_round_trips_small_payload() {
        let original = b"hello embedded world";
        let encoded = gzip_base64(original);

        let decoded = decode_embedded_gzip_base64(&encoded).expect("decode embedded payload");
        assert_eq!(decoded, original);
    }

    #[test]
    fn decode_embedded_gzip_base64_rejects_oversized_payload() {
        let oversized = vec![b'A'; 1024];
        let encoded = gzip_base64(&oversized);
        let result = decode_embedded_gzip_base64_with_limit(&encoded, 128);

        match result {
            Err(JacsError::DocumentTooLarge { size, max_size }) => {
                assert!(size > max_size);
                assert_eq!(max_size, 128);
            }
            other => panic!("expected DocumentTooLarge, got {:?}", other),
        }
    }
}
