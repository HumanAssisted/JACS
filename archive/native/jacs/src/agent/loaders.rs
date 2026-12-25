use crate::agent::Agent;
use crate::agent::boilerplate::BoilerPlate;
use crate::agent::security::SecurityTraits;
use crate::config::{NetworkCapability, ensure_network_access};
// encrypt/decrypt now use _with_password variants via agent-scoped resolution
use crate::error::JacsError;
use crate::rate_limit::RateLimiter;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use flate2::Compression;
use flate2::write::GzEncoder;
use secrecy::ExposeSecret;

use crate::time_utils;
use crate::validation::require_relative_path_safe;
use std::fs::OpenOptions;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;
use std::sync::OnceLock;
use tracing::{debug, error, info, warn};

/// Rate limiter for remote key service requests (2 req/s, burst of 3).
static REMOTE_KEY_RATE_LIMITER: OnceLock<RateLimiter> = OnceLock::new();

fn remote_key_rate_limiter() -> &'static RateLimiter {
    REMOTE_KEY_RATE_LIMITER.get_or_init(|| RateLimiter::new(2.0, 3))
}

fn write_private_key_securely(path: &str, key_bytes: &[u8]) -> Result<(), JacsError> {
    let path_obj = Path::new(path);

    if let Some(parent) = path_obj.parent() {
        std::fs::create_dir_all(parent).map_err(|e| {
            format!(
                "Failed to create key directory '{}': {}",
                parent.display(),
                e
            )
        })?;
    }

    let mut options = OpenOptions::new();
    options.write(true).create_new(true);

    #[cfg(unix)]
    {
        options.mode(0o600);
    }

    let mut file = options.open(path_obj).map_err(|e| {
        format!(
            "Refusing to write private key at '{}': {}. \
            Private key files must be created once with owner-only permissions (0600).",
            path_obj.display(),
            e
        )
    })?;

    file.write_all(key_bytes)?;
    file.sync_all()?;
    Ok(())
}

/// This environment variable determine if files are saved to the filesystem at all
/// if you are building something that passing data through to a database, you'd set this flag to 0 or False
///
/// The goal of fileloader is to prevent fileloading into arbitrary directories
/// by centralizing all filesystem access
/// Only an initilaized agent can perform some of the functions by calling isready()
/// as an attempt to ensure actions on the filesystem requiring
/// the agent are acted out by the agent
pub trait FileLoader {
    // utils

    fn fs_docs_load_all(&mut self) -> Result<Vec<String>, Vec<JacsError>>;
    fn fs_agent_load(&self, agentid: &str) -> Result<String, JacsError>;
    // fn fs_agent_new(&self, filename: &String) -> Result<String, JacsError>;
    // fn fs_document_new(&self, filename: &String) -> Result<String, JacsError>;
    // fn fs_document_load(&self, document_id: &String) -> Result<String, JacsError>;
    fn fs_preload_keys(
        &mut self,
        private_key_filename: &str,
        public_key_filename: &str,
        custom_key_algorithm: Option<String>,
    ) -> Result<(), JacsError>;
    fn fs_save_keys(&mut self) -> Result<(), JacsError>;
    fn fs_load_keys(&mut self) -> Result<(), JacsError>;

    // save
    // fn fs_docs_save_all(&mut self) -> Result<Vec<String>, JacsError>;
    fn fs_agent_save(&self, agentid: &str, agent_string: &str) -> Result<String, JacsError>;
    fn fs_document_save(
        &self,
        document_id: &str,
        document_string: &str,
        output_filename: Option<String>,
    ) -> Result<String, JacsError>;

    fn fs_document_archive(&self, lookup_key: &str) -> Result<(), JacsError>;
    fn load_public_key_file(&self, filename: &str) -> Result<Vec<u8>, JacsError>;
    fn load_private_key(&self, filename: &str) -> Result<Vec<u8>, JacsError>;
    fn save_private_key(&self, filename: &str, private_key: &[u8]) -> Result<String, JacsError>;
    fn create_backup(&self, file_path: &str) -> Result<String, JacsError>;
    /// used to get base64 content from a filepath
    fn fs_get_document_content(&self, document_filepath: String) -> Result<String, JacsError>;
    fn fs_load_public_key(&self, hash: &str) -> Result<Vec<u8>, JacsError>;
    fn use_filesystem(&self) -> bool;
    fn fs_load_public_key_type(&self, agent_id_and_version: &str) -> Result<String, JacsError>;
    fn fs_save_remote_public_key(
        &self,
        agent_id_and_version: &str,
        public_key: &[u8],
        public_key_enc_type: &[u8],
    ) -> Result<(), JacsError>;
    fn make_data_directory_path(&self, filename: &str) -> Result<String, JacsError>;
    fn make_key_directory_path(&self, filename: &str) -> Result<String, JacsError>;
}

#[cfg(not(target_arch = "wasm32"))]
impl FileLoader for Agent {
    fn use_filesystem(&self) -> bool {
        // Handle Option<Config> and Option<String> from getter
        self.config.as_ref().is_some_and(|conf| {
            matches!(
                conf.jacs_default_storage().as_deref(),
                Some("fs" | "remote")
            )
        })
    }

    fn fs_save_keys(&mut self) -> Result<(), JacsError> {
        // Get private key filename: ONLY from config
        let private_key_filename = self
            .config
            .as_ref()
            .ok_or_else(|| {
                "fs_save_keys failed: Agent config is missing. Ensure the agent is initialized with a valid configuration before saving keys.".to_string()
            })?
            .jacs_agent_private_key_filename()
            .as_deref()
            .ok_or_else(|| {
                "fs_save_keys failed: 'jacs_agent_private_key_filename' not found in config. Add this field to your jacs.config.json or set JACS_AGENT_PRIVATE_KEY_FILENAME environment variable.".to_string()
            })?
            .to_string();

        // Get public key filename: ONLY from config
        let public_key_filename = self
            .config
            .as_ref()
            .ok_or_else(|| {
                "fs_save_keys failed: Agent config is missing. Ensure the agent is initialized with a valid configuration before saving keys.".to_string()
            })?
            .jacs_agent_public_key_filename()
            .as_deref()
            .ok_or_else(|| {
                "fs_save_keys failed: 'jacs_agent_public_key_filename' not found in config. Add this field to your jacs.config.json or set JACS_AGENT_PUBLIC_KEY_FILENAME environment variable.".to_string()
            })?
            .to_string();

        let absolute_public_key_path = self.make_key_directory_path(&public_key_filename)?;
        let absolute_private_key_path = self.make_key_directory_path(&private_key_filename)?;

        let binding = self.get_private_key()?;
        let borrowed_key = binding.expose_secret();
        // Use secure decryption - ZeroizingVec will be zeroized when it goes out of scope
        let key_vec =
            super::decrypt_with_agent_password(borrowed_key, self.password(), self.id.as_deref())?;

        self.save_private_key(&absolute_private_key_path, key_vec.as_slice())?;

        self.storage
            .save_file(&absolute_public_key_path, &self.get_public_key()?)?;

        Ok(())
    }

    fn fs_load_keys(&mut self) -> Result<(), JacsError> {
        let private_key_filename = self
            .config
            .as_ref()
            .ok_or_else(|| {
                "fs_load_keys failed: Agent config is missing. Ensure agent is initialized with a valid configuration before loading keys.".to_string()
            })?
            .jacs_agent_private_key_filename()
            .as_deref()
            .ok_or_else(|| {
                "fs_load_keys failed: 'jacs_agent_private_key_filename' not found in config. Add this field to your jacs.config.json or set JACS_AGENT_PRIVATE_KEY_FILENAME environment variable.".to_string()
            })?
            .to_string();

        // Get public key filename: ONLY from config
        let public_key_filename = self
            .config
            .as_ref()
            .ok_or_else(|| {
                "fs_load_keys failed: Agent config is missing during public key filename lookup.".to_string()
            })?
            .jacs_agent_public_key_filename()
            .as_deref()
            .ok_or_else(|| {
                "fs_load_keys failed: 'jacs_agent_public_key_filename' not found in config. Add this field to your jacs.config.json or set JACS_AGENT_PUBLIC_KEY_FILENAME environment variable.".to_string()
            })?
            .to_string();

        let private_key = self.load_private_key(&private_key_filename).map_err(|e| {
            format!(
                "fs_load_keys failed: Could not load private key from file '{}': {}",
                private_key_filename, e
            )
        })?;
        let agents_public_key = self.load_private_key(&public_key_filename).map_err(|e| {
            format!(
                "fs_load_keys failed: Could not load public key from file '{}': {}",
                public_key_filename, e
            )
        })?;

        let key_algorithm = self
            .config
            .as_ref()
            .ok_or_else(|| {
                "fs_load_keys failed: Agent config is missing during key algorithm lookup.".to_string()
            })?
            .jacs_agent_key_algorithm()
            .as_deref()
            .ok_or_else(|| {
                "fs_load_keys failed: 'jacs_agent_key_algorithm' not found in config. Add this field to your jacs.config.json or set JACS_AGENT_KEY_ALGORITHM environment variable.".to_string()
            })?
            .to_string();

        self.set_keys(private_key, agents_public_key, &key_algorithm)
            .map_err(|e| {
                format!(
                    "fs_load_keys failed: Could not set keys with algorithm '{}': {}",
                    key_algorithm, e
                )
            })?;

        Ok(())
    }

    /// in JACS the public keys need to be added manually
    fn fs_load_public_key(&self, hash: &str) -> Result<Vec<u8>, JacsError> {
        let public_key_path = format!("public_keys/{}.pem", hash);
        let absolute_public_key_path = self.make_data_directory_path(&public_key_path)?;
        self.storage
            .get_file(&absolute_public_key_path, None)
            .map_err(|e| {
                format!(
                    "fs_load_public_key failed: Could not load public key for hash '{}' from path '{}': {}",
                    hash, absolute_public_key_path, e
                ).into()
            })
    }

    fn fs_load_public_key_type(&self, hash: &str) -> Result<String, JacsError> {
        let public_key_path = format!("public_keys/{}.enc_type", hash);
        let absolute_public_key_path = self.make_data_directory_path(&public_key_path)?;
        let bytes = self.storage.get_file(&absolute_public_key_path, None).map_err(|e| {
            format!(
                "fs_load_public_key_type failed: Could not load encryption type for hash '{}' from path '{}': {}",
                hash, absolute_public_key_path, e
            )
        })?;
        let enc_type = String::from_utf8(bytes).map_err(|e| {
            format!(
                "fs_load_public_key_type failed: Encryption type file for hash '{}' contains invalid UTF-8: {}",
                hash, e
            )
        })?;
        if crate::crypt::is_rsa_algorithm(&enc_type) {
            return Err(JacsError::CryptoError(format!(
                "RSA cached public key algorithm '{}' has been removed and is not supported by JACS.",
                enc_type.trim()
            )));
        }
        Ok(enc_type)
    }

    /// in JACS the public keys need to be added manually
    fn fs_save_remote_public_key(
        &self,
        agent_id_and_version: &str,
        public_key: &[u8],
        public_key_enc_type: &[u8],
    ) -> Result<(), JacsError> {
        if let Ok(enc_type) = std::str::from_utf8(public_key_enc_type)
            && crate::crypt::is_rsa_algorithm(enc_type)
        {
            return Err(JacsError::CryptoError(format!(
                "RSA public key algorithm '{}' has been removed and cannot be stored in the JACS key cache.",
                enc_type.trim()
            )));
        }
        let public_key_path = format!("public_keys/{}.pem", agent_id_and_version);
        let enc_type_path = format!("public_keys/{}.enc_type", agent_id_and_version);
        let absolute_public_key_path = self.make_data_directory_path(&public_key_path)?;
        let absolute_enc_type_path = self.make_data_directory_path(&enc_type_path)?;
        self.storage
            .save_file(&absolute_public_key_path, public_key)?;
        self.storage
            .save_file(&absolute_enc_type_path, public_key_enc_type)?;

        Ok(())
    }

    /// a way to load keys that aren't default
    fn fs_preload_keys(
        &mut self,
        private_key_filename: &str,
        public_key_filename: &str,
        custom_key_algorithm: Option<String>,
    ) -> Result<(), JacsError> {
        let private_path = self.make_key_directory_path(private_key_filename).map_err(|e| {
            format!(
                "fs_preload_keys failed: Could not construct path for private key file '{}': {}",
                private_key_filename, e
            )
        })?;
        let public_path = self
            .make_key_directory_path(public_key_filename)
            .map_err(|e| {
                format!(
                    "fs_preload_keys failed: Could not construct path for public key file '{}': {}",
                    public_key_filename, e
                )
            })?;

        let private_key = self.storage.get_file(&private_path, None).map_err(|e| {
            format!(
                "fs_preload_keys failed: Could not read private key from '{}': {}",
                private_path, e
            )
        })?;
        let public_key = self.storage.get_file(&public_path, None).map_err(|e| {
            format!(
                "fs_preload_keys failed: Could not read public key from '{}': {}",
                public_path, e
            )
        })?;

        // Determine the key algorithm with priority: custom -> config -> env var
        let key_algorithm = if let Some(algo) = custom_key_algorithm {
            // 1. Use custom_key_algorithm if provided
            algo
        } else {
            // 2. If no custom algo, try config
            self.config
                .as_ref()
                .ok_or_else(|| {
                    "fs_preload_keys failed: No custom_key_algorithm provided and agent config is missing. \
                        Provide a key algorithm or ensure the agent has a valid configuration.".to_string()
                })?
                .get_key_algorithm()
                .map_err(|e| {
                    format!(
                        "fs_preload_keys failed: Could not determine key algorithm from config: {}",
                        e
                    )
                })?
        };

        self.set_keys(private_key, public_key, &key_algorithm).map_err(|e| {
            format!(
                "fs_preload_keys failed: Could not set keys (private='{}', public='{}', algorithm='{}'): {}",
                private_key_filename, public_key_filename, key_algorithm, e
            )
        })?;

        Ok(())
    }

    /// function used to load all documents present
    fn fs_docs_load_all(&mut self) -> Result<Vec<String>, Vec<JacsError>> {
        let mut errors: Vec<JacsError> = Vec::new();
        let mut documents: Vec<String> = Vec::new();

        // Handle Result from make_data_directory_path manually
        let agent_path = match self.make_data_directory_path("agent") {
            Ok(path) => path,
            Err(e) => {
                errors.push(e);
                // Cannot proceed without the agent path, return collected errors
                return Err(errors);
            }
        };
        let documents_path = match self.make_data_directory_path("documents") {
            Ok(path) => path,
            Err(e) => {
                errors.push(e);
                // Cannot proceed without the documents path, return collected errors
                return Err(errors);
            }
        };

        let paths = vec![agent_path, documents_path];

        for prefix in paths {
            match self.storage.list(&prefix, None) {
                Ok(files) => {
                    for file_path in files {
                        match self.storage.get_file(&file_path, None) {
                            Ok(contents) => match String::from_utf8(contents) {
                                Ok(doc) => documents.push(doc),
                                Err(e) => errors.push(JacsError::Internal {
                                    message: e.to_string(),
                                }),
                            },
                            Err(e) => errors.push(JacsError::from(e)),
                        }
                    }
                }
                Err(e) => errors.push(JacsError::from(e)),
            }
        }

        if !errors.is_empty() {
            error!("errors loading documents {:?}", errors);
            Err(errors)
        } else {
            Ok(documents)
        }
    }

    fn fs_agent_load(&self, agentid: &str) -> Result<String, JacsError> {
        // Expects logical agentid (no .json)
        info!("[fs_agent_load] Loading using agent ID: {}", agentid);

        // Construct the relative path for storage lookup
        let relative_path = format!("agent/{}.json", agentid);
        info!(
            "[fs_agent_load] Attempting to get file from relative path: {}",
            relative_path
        );

        let absolute_path = self.make_data_directory_path(&relative_path).map_err(|e| {
            format!(
                "fs_agent_load failed for agent '{}': Could not construct data directory path for '{}': {}",
                agentid, relative_path, e
            )
        })?;
        let contents = self.storage.get_file(&absolute_path, None).map_err(|e| {
            error!(
                "[fs_agent_load] Failed to get file from path '{}': {}",
                absolute_path, e
            );
            format!(
                "fs_agent_load failed for agent '{}': Could not read agent file from '{}': {}. \
                Ensure the agent file exists and the data directory is correctly configured.",
                agentid, absolute_path, e
            )
        })?;

        info!("[fs_agent_load] Successfully loaded file content.");
        String::from_utf8(contents).map_err(|e| {
            format!(
                "fs_agent_load failed for agent '{}': Agent file at '{}' contains invalid UTF-8: {}",
                agentid, absolute_path, e
            ).into()
        })
    }

    fn fs_agent_save(&self, agentid: &str, agent_string: &str) -> Result<String, JacsError> {
        info!("[fs_agent_save] Starting save for agent ID: {}", agentid);

        // Construct the relative path for storage operations
        let relative_path_str = format!("agent/{}.json", agentid);
        let absolute_path_str = self.make_data_directory_path(&relative_path_str)?;
        info!(
            "[fs_agent_save] Calculated relative path for storage ops: {}",
            absolute_path_str
        );

        match self.storage.file_exists(&absolute_path_str, None) {
            Ok(true) => {
                // Construct relative backup path
                let relative_backup_path = format!("{}.bak", absolute_path_str);
                let absolute_backup_path = self.make_data_directory_path(&relative_backup_path)?;
                warn!(
                    "[fs_agent_save] Agent file exists (relative path), backing up to: {}",
                    absolute_backup_path
                );
                match self
                    .storage
                    .rename_file(&absolute_path_str, &absolute_backup_path)
                {
                    Ok(_) => info!("[fs_agent_save] Backup successful (using relative paths)."),
                    Err(e) => {
                        error!(
                            "[fs_agent_save] Backup rename failed (relative paths): {}. Continuing save attempt.",
                            e
                        );
                    }
                }
            }
            Ok(false) => {
                info!("[fs_agent_save] No existing file found at relative path. No backup needed.");
            }
            Err(e) => {
                error!(
                    "[fs_agent_save] Error checking file existence for backup (relative path): {}. Continuing save attempt.",
                    e
                );
            }
        }

        // Actual save operation using RELATIVE path
        info!(
            "[fs_agent_save] Calling storage.save_file with relative path: {}",
            absolute_path_str
        );
        self.storage
            .save_file(&absolute_path_str, agent_string.as_bytes())
            .map_err(|e| {
                error!(
                    "[fs_agent_save] storage.save_file failed (relative path): {}",
                    e
                );
                JacsError::StorageError(e.to_string())
            })?;

        info!(
            "[fs_agent_save] Save successful. Returning absolute path: {}",
            absolute_path_str
        );
        Ok(absolute_path_str)
    }

    fn fs_document_archive(&self, lookup_key: &str) -> Result<(), JacsError> {
        let document_filename = format!("{}.json", lookup_key);
        let old_path = format!("documents/{}", document_filename);
        let new_path = format!("documents/archive/{}", document_filename);
        let old_document_path = self.make_data_directory_path(&old_path)?;
        let new_document_path = self.make_data_directory_path(&new_path)?;

        let contents = self.storage.get_file(&old_document_path, None)?;
        self.storage.save_file(&new_document_path, &contents)?;
        Ok(())
    }

    fn fs_document_save(
        &self,
        document_id: &str,
        document_string: &str,
        output_filename: Option<String>,
    ) -> Result<String, JacsError> {
        if let Err(e) = self.check_data_directory() {
            error!("Failed to check data directory: {}", e);
        }

        let documentoutput_filename = match output_filename {
            Some(filename) => filename,
            _ => document_id.to_string(),
        };

        let document_path = self.make_data_directory_path(&documentoutput_filename)?;

        // Use MultiStorage to save the file
        self.storage
            .save_file(&document_path, document_string.as_bytes())?;

        Ok(document_path)
    }

    fn fs_get_document_content(&self, document_filepath: String) -> Result<String, JacsError> {
        encode_document_content(&self.storage.get_file(&document_filepath, None)?)
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_public_key_file(&self, filename: &str) -> Result<Vec<u8>, JacsError> {
        self.storage.get_file(filename, None).map_err(|e| {
            let suggestion = if e.to_string().contains("not found")
                || e.to_string().contains("NotFound")
            {
                " Ensure the key file exists or run key generation first."
            } else if e.to_string().contains("permission") || e.to_string().contains("Permission") {
                " Check file permissions - the key file may not be readable by the current user."
            } else {
                ""
            };
            format!(
                "Failed to read key file '{}': {}.{}",
                filename, e, suggestion
            )
            .into()
        })
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn load_private_key(&self, filename: &str) -> Result<Vec<u8>, JacsError> {
        let filepath = self.make_key_directory_path(filename).map_err(|e| {
            format!(
                "load_private_key failed: Could not construct key directory path for '{}': {}",
                filename, e
            )
        })?;
        let loaded_key = self.load_public_key_file(&filepath).map_err(|e| {
            format!(
                "load_private_key failed: Could not read key file at '{}': {}",
                filepath, e
            )
        })?;
        if filename.ends_with(".enc") {
            // Use secure decryption - the ZeroizingVec will be zeroized after we extract the bytes
            let decrypted = super::decrypt_with_agent_password(&loaded_key, self.password(), self.id.as_deref()).map_err(|e| {
                format!(
                    "Failed to decrypt private key from '{}': {}. \
                    Verify that JACS_PRIVATE_KEY_PASSWORD is set to the correct password used during key generation.",
                    filepath, e
                )
            })?;
            // Clone the bytes out - the ZeroizingVec will be zeroized when dropped
            // Note: The caller (set_keys) will immediately re-encrypt this
            Ok(decrypted.as_slice().to_vec())
        } else {
            Ok(loaded_key)
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    fn save_private_key(
        &self,
        full_filepath: &str,
        private_key: &[u8],
    ) -> Result<String, JacsError> {
        // SECURITY: Require encryption password. Never write private keys unencrypted.
        // Use agent-scoped password if available, otherwise resolve from env/jenv/keychain.
        let resolved_pw = crate::crypt::aes_encrypt::resolve_private_key_password(
            self.password(),
            self.id.as_deref(),
        )
        .map_err(|_| {
            JacsError::from(
                "SECURITY: Refusing to save private key without encryption. \
                Set JACS_PRIVATE_KEY_PASSWORD, JACS_PASSWORD_FILE, or configure OS keychain.",
            )
        })?;

        let encrypted_key = crate::crypt::aes_encrypt::encrypt_private_key_with_password(
            private_key,
            &resolved_pw,
        )?;
        let final_path = if !full_filepath.ends_with(".enc") {
            format!("{}.enc", full_filepath)
        } else {
            full_filepath.to_string()
        };
        write_private_key_securely(&final_path, &encrypted_key)?;
        Ok(final_path)
    }
    /// private Helper function to create a backup file name based on the current timestamp
    #[cfg(not(target_arch = "wasm32"))]
    fn create_backup(&self, file_path: &str) -> Result<String, JacsError> {
        let timestamp = time_utils::backup_timestamp_suffix();

        // Split the path into directory and filename
        let path = Path::new(file_path);
        let file_stem = path
            .file_stem()
            .and_then(|stem| stem.to_str())
            .ok_or_else(|| JacsError::FileReadFailed {
                path: file_path.to_string(),
                reason: "Failed to read file stem".to_string(),
            })?;
        let extension = path.extension().and_then(|ext| ext.to_str()).unwrap_or("");

        // Create the backup path
        let backup_filename = format!("{}.{}.{}", timestamp, file_stem, extension);
        let parent = path.parent().and_then(|p| p.to_str()).unwrap_or("");
        let backup_path = format!("{}/{}", parent, backup_filename);

        // Copy the file using MultiStorage
        let contents = self.storage.get_file(file_path, None)?;
        self.storage.save_file(&backup_path, &contents)?;
        debug!("Backup path: {}", backup_path);
        Ok(backup_path)
    }

    fn make_data_directory_path(&self, filename: &str) -> Result<String, JacsError> {
        // Path validated to prevent traversal from untrusted input (e.g. publicKeyHash).
        require_relative_path_safe(filename).map_err::<JacsError, _>(|e| e.to_string().into())?;
        // Fail if config or specific directory is missing
        let mut data_dir = self
            .config
            .as_ref()
            .ok_or_else(|| {
                format!(
                    "make_data_directory_path failed for '{}': Agent config is missing. \
                    Ensure the agent is initialized with a valid configuration.",
                    filename
                )
            })?
            .jacs_data_directory()
            .as_deref()
            .ok_or_else(|| {
                format!(
                    "make_data_directory_path failed for '{}': 'jacs_data_directory' not found in config. \
                    Add this field to your jacs.config.json or set JACS_DATA_DIRECTORY environment variable.",
                    filename
                )
            })?;
        data_dir = data_dir.strip_prefix("./").unwrap_or(data_dir);

        // When the data directory is absolute and falls within the storage root,
        // strip the root prefix so the storage backend does not double it.
        let data_path = std::path::Path::new(data_dir);
        let relative_data_dir = if data_path.is_absolute() {
            if let Some(root) = self.storage.root() {
                data_path
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| data_dir.to_string())
            } else {
                data_dir.to_string()
            }
        } else {
            data_dir.to_string()
        };

        debug!("data_dir {} filename {}", relative_data_dir, filename);
        let path = format!("{}/{}", relative_data_dir, filename);
        debug!("Data directory path: {}", path);
        Ok(path)
    }
    fn make_key_directory_path(&self, filename: &str) -> Result<String, JacsError> {
        // Path validated to prevent traversal from untrusted input.
        require_relative_path_safe(filename).map_err::<JacsError, _>(|e| e.to_string().into())?;
        // Reuse the authenticated, config-relative path installed on Agent.
        let key_dir = self
            .key_paths()
            .ok_or_else(|| {
                format!(
                    "make_key_directory_path failed for '{}': Agent key paths are missing. \
                    Ensure the agent is initialized with a verified configuration.",
                    filename
                )
            })?
            .key_directory
            .as_str();

        // When the key directory is absolute and falls within the storage root,
        // strip the root prefix so the storage backend does not double it.
        let key_path_obj = std::path::Path::new(key_dir);
        let relative_key_dir = if key_path_obj.is_absolute() {
            if let Some(root) = self.storage.root() {
                key_path_obj
                    .strip_prefix(root)
                    .map(|p| p.to_string_lossy().to_string())
                    .unwrap_or_else(|_| key_dir.to_string())
            } else {
                key_dir.to_string()
            }
        } else {
            key_dir.to_string()
        };
        let path = format!("{}/{}", relative_key_dir, filename);
        debug!("Key directory path: {}", path);
        Ok(path)
    }
}

/// Encodes the contents of an attached file the way documents carry and hash them.
pub(crate) fn encode_document_content(contents: &[u8]) -> Result<String, JacsError> {
    // Compress the contents using gzip
    let mut gz_encoder = GzEncoder::new(Vec::new(), Compression::default());
    gz_encoder.write_all(contents)?;
    let compressed_contents = gz_encoder.finish()?;

    // Encode the compressed contents using the standard base64 engine
    Ok(STANDARD.encode(&compressed_contents))
}

/// Public key information retrieved from a remote key service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    /// The raw public key bytes.
    pub public_key: Vec<u8>,
    /// The cryptographic algorithm (e.g., "ed25519").
    pub algorithm: String,
    /// The hash of the public key for verification.
    pub hash: String,
}

/// Decode a registry response without confusing its transport checksum with a
/// document key reference. `sha256:` hashes the exact returned representation;
/// the historical bare checksum hashes the decoded native key alias.
pub(crate) fn decode_remote_key_response(
    value: &serde_json::Value,
) -> Result<PublicKeyInfo, JacsError> {
    let field = |name: &str| {
        value[name]
            .as_str()
            .ok_or_else(|| JacsError::ValidationError(format!("Missing registry {name}")))
    };
    let representation = field("public_key")?;
    let algorithm = field("algorithm")?;
    let declared = field("public_key_hash")?;
    let public_key = crate::key_resolution::decode_key_representation(representation, algorithm)?;
    let expanded = ["jacs_id", "version", "public_key_b64", "public_key_raw_b64"]
        .iter()
        .any(|name| value.get(*name).is_some());
    if expanded {
        uuid::Uuid::parse_str(field("jacs_id")?)
            .map_err(|e| JacsError::ValidationError(e.to_string()))?;
        uuid::Uuid::parse_str(field("version")?)
            .map_err(|e| JacsError::ValidationError(e.to_string()))?;
        let wire = base64::engine::general_purpose::STANDARD
            .decode(field("public_key_b64")?)
            .map_err(|e| JacsError::CryptoError(e.to_string()))?;
        let raw = base64::engine::general_purpose::STANDARD
            .decode(field("public_key_raw_b64")?)
            .map_err(|e| JacsError::CryptoError(e.to_string()))?;
        if wire != representation.as_bytes() || raw != public_key {
            return Err(JacsError::ValidationError(
                "Registry public-key representations disagree".into(),
            ));
        }
    }
    if value.get("revoked_at").is_some_and(|v| !v.is_null())
        || value.get("status").and_then(serde_json::Value::as_str) == Some("revoked")
    {
        return Err(JacsError::TrustError(
            "Registry reports a revoked key".into(),
        ));
    }
    let expected = if declared.starts_with("sha256:") {
        format!(
            "sha256:{}",
            crate::crypt::hash::hash_bytes(representation.as_bytes())
        )
    } else if expanded {
        // Current expanded API's unprefixed (human-key) contract hashes raw
        // bytes. The old minimal response contract retains its native alias.
        crate::crypt::hash::hash_bytes(&public_key)
    } else {
        crate::crypt::hash::hash_public_key(&public_key)
    };
    if declared.is_empty() || declared != expected {
        return Err(JacsError::SignatureVerificationFailed {
            reason: "Registry transport public_key_hash does not match its declared representation"
                .into(),
        });
    }
    Ok(PublicKeyInfo {
        public_key,
        algorithm: algorithm.into(),
        hash: declared.into(),
    })
}

/// Maximum number of HTTP redirects to follow when fetching a remote key.
#[cfg(not(target_arch = "wasm32"))]
const MAX_REMOTE_KEY_REDIRECTS: usize = 3;

/// Maximum number of bytes to read from a remote key-service response body.
/// A public-key PEM/JSON payload is only a few KB; this bound prevents an
/// oversized or streaming body from exhausting memory.
#[cfg(not(target_arch = "wasm32"))]
const MAX_REMOTE_KEY_RESPONSE_BYTES: usize = 64 * 1024;

/// Decodes a public key from either PEM or Base64 format.
///
/// The remote key service may return public keys in two formats:
/// - PEM format: starts with "-----BEGIN" and contains Base64-encoded data between headers
/// - Raw Base64: direct Base64 encoding of the key bytes
///
/// This function auto-detects the format and decodes accordingly.
#[cfg(all(test, not(target_arch = "wasm32")))]
fn decode_public_key(key_data: &str) -> Result<Vec<u8>, JacsError> {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

    let trimmed = key_data.trim();

    if trimmed.starts_with("-----BEGIN") {
        // PEM format - extract the Base64 content between headers
        decode_pem_public_key(trimmed)
    } else {
        // Assume raw Base64
        BASE64_STANDARD.decode(trimmed).map_err(|e| {
            JacsError::CryptoError(format!(
                "Invalid base64 encoding in public key from remote key service: {}",
                e
            ))
        })
    }
}

/// Decodes a PEM-encoded public key.
///
/// Extracts the Base64 content between the BEGIN and END markers,
/// removes whitespace, and decodes the resulting Base64 string.
#[cfg(all(test, not(target_arch = "wasm32")))]
fn decode_pem_public_key(pem_data: &str) -> Result<Vec<u8>, JacsError> {
    use base64::engine::general_purpose::STANDARD as BASE64_STANDARD;

    // Find the end of the BEGIN header line (after "-----BEGIN ... -----")
    // We need to find the closing "-----" of the BEGIN line
    let begin_marker = "-----BEGIN";
    let begin_start = pem_data.find(begin_marker).ok_or_else(|| {
        JacsError::CryptoError("Invalid PEM format: missing BEGIN marker".to_string())
    })?;

    // Find the closing "-----" after BEGIN
    let after_begin = begin_start + begin_marker.len();
    let begin_close = pem_data[after_begin..]
        .find("-----")
        .map(|pos| after_begin + pos + 5)
        .ok_or_else(|| {
            JacsError::CryptoError("Invalid PEM format: incomplete BEGIN header".to_string())
        })?;

    // Find the END marker
    let end_start = pem_data.rfind("-----END").ok_or_else(|| {
        JacsError::CryptoError("Invalid PEM format: missing END marker".to_string())
    })?;

    if end_start <= begin_close {
        return Err(JacsError::CryptoError(
            "Invalid PEM format: no content between headers".to_string(),
        ));
    }

    // Extract the Base64 content between headers, removing all whitespace
    let base64_content: String = pem_data[begin_close..end_start]
        .chars()
        .filter(|c| !c.is_whitespace())
        .collect();

    if base64_content.is_empty() {
        return Err(JacsError::CryptoError(
            "Invalid PEM format: no content between headers".to_string(),
        ));
    }

    BASE64_STANDARD.decode(&base64_content).map_err(|e| {
        JacsError::CryptoError(format!(
            "Invalid base64 encoding in PEM public key from remote key service: {}",
            e
        ))
    })
}

/// Fetches a public key from a remote key service.
///
/// This function retrieves the public key for a specific agent and version
/// from a remote key distribution service. It is used to obtain trusted public
/// keys for verifying agent signatures without requiring local key storage.
///
/// # Arguments
///
/// * `agent_id` - The unique identifier of the agent whose key to fetch.
/// * `version` - The version of the agent's key to fetch.
///
/// # Returns
///
/// Returns `Ok(PublicKeyInfo)` containing the public key, algorithm, and hash
/// on success.
///
/// # Errors
///
/// * `JacsError::KeyNotFound` - The agent or key version was not found (404).
/// * `JacsError::NetworkError` - Connection, timeout, or other HTTP errors.
/// * `JacsError::CryptoError` - The returned key has invalid base64 encoding.
///
/// # Environment Variables
///
/// * `JACS_KEYS_BASE_URL` - Base URL for the key service. Falls back to
///   `HAI_KEYS_BASE_URL` for backward compatibility. Defaults to `https://hai.ai`.
/// * `JACS_KEY_FETCH_RETRIES` - Number of retry attempts for network errors.
///   Falls back to `HAI_KEY_FETCH_RETRIES`. Defaults to 3.
///   Set to 0 to disable retries.
///
/// # Example
///
/// ```rust,ignore
/// use jacs::agent::loaders::{fetch_remote_public_key, PublicKeyInfo};
///
/// let key_info = fetch_remote_public_key(
///     "550e8400-e29b-41d4-a716-446655440000",
///     "1"
/// )?;
///
/// println!("Algorithm: {}", key_info.algorithm);
/// println!("Hash: {}", key_info.hash);
/// ```
#[cfg(not(target_arch = "wasm32"))]
fn resolve_keys_base_url() -> String {
    // JACS_KEYS_BASE_URL is preferred; HAI_KEYS_BASE_URL kept for backward compat.
    // Default uses the HAI root host where key lookup routes are served.
    std::env::var("JACS_KEYS_BASE_URL")
        .or_else(|_| std::env::var("HAI_KEYS_BASE_URL"))
        .unwrap_or_else(|_| "https://hai.ai".to_string())
}

/// Test helper for the centralized secure-fetch transport policy.
#[cfg(all(not(target_arch = "wasm32"), test))]
fn is_key_url_in_policy(url_str: &str) -> bool {
    let Ok(url) = reqwest::Url::parse(url_str) else {
        return false;
    };
    let allow_loopback = crate::secure_fetch::is_exact_textual_loopback_endpoint(url_str);
    crate::secure_fetch::validate_transport_url(&url, allow_loopback, "remote key service").is_ok()
}

#[cfg(not(target_arch = "wasm32"))]
fn build_remote_key_lookup_url(base_url: &str, agent_id: &str, version: &str) -> String {
    format!(
        "{}/jacs/v1/agents/{}/keys/{}",
        base_url.trim_end_matches('/'),
        agent_id,
        version
    )
}

#[cfg(not(target_arch = "wasm32"))]
pub fn fetch_remote_public_key(agent_id: &str, version: &str) -> Result<PublicKeyInfo, JacsError> {
    // Validate agent_id and version are valid UUIDs to prevent URL path traversal
    uuid::Uuid::parse_str(agent_id).map_err(|e| {
        JacsError::ValidationError(format!(
            "Invalid agent_id '{}' for remote key fetch: must be a valid UUID. {}",
            agent_id, e
        ))
    })?;
    uuid::Uuid::parse_str(version).map_err(|e| {
        JacsError::ValidationError(format!(
            "Invalid version '{}' for remote key fetch: must be a valid UUID. {}",
            version, e
        ))
    })?;

    // Get retry count from environment or use default of 3
    // JACS_KEY_FETCH_RETRIES is preferred; HAI_KEY_FETCH_RETRIES kept for backward compat
    let max_retries: u32 = std::env::var("JACS_KEY_FETCH_RETRIES")
        .or_else(|_| std::env::var("HAI_KEY_FETCH_RETRIES"))
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(3);

    // Get base URL from environment or use default.
    let base_url = resolve_keys_base_url();

    let parsed_base = reqwest::Url::parse(&base_url)
        .map_err(|e| JacsError::ConfigError(format!("Invalid JACS_KEYS_BASE_URL: {}", e)))?;
    let allow_loopback = crate::secure_fetch::is_exact_textual_loopback_endpoint(&base_url);
    crate::secure_fetch::validate_transport_url(
        &parsed_base,
        allow_loopback,
        "remote key service",
    )
    .map_err(|_| {
        JacsError::ConfigError(
            "JACS_KEYS_BASE_URL must use HTTPS. Only an exact textual loopback endpoint is allowed over HTTP for testing, and credentials/fragments are forbidden."
                .to_string(),
        )
    })?;

    let url = build_remote_key_lookup_url(&base_url, agent_id, version);

    ensure_network_access(NetworkCapability::RemoteKeyFetch)?;

    info!(
        "Fetching public key from remote service: agent_id={}, version={}",
        agent_id, version
    );

    let fetch_policy = crate::secure_fetch::SecureFetchPolicy::new(
        "remote key service",
        MAX_REMOTE_KEY_RESPONSE_BYTES,
        &["application/json"],
    )
    .max_redirects(MAX_REMOTE_KEY_REDIRECTS)
    .allow_exact_loopback(allow_loopback);

    // Retry loop with exponential backoff
    let mut last_error: JacsError =
        JacsError::NetworkError("No attempts made to fetch public key".to_string());

    for attempt in 1..=max_retries + 1 {
        // Rate limit outgoing requests to avoid overwhelming the key service
        remote_key_rate_limiter().acquire();

        match fetch_public_key_attempt(&url, agent_id, version, &fetch_policy) {
            Ok(result) => return Ok(result),
            Err(err) => {
                // Don't retry on 404 - the key doesn't exist
                if matches!(err, JacsError::KeyNotFound { .. }) {
                    return Err(err);
                }

                // Don't retry on non-retryable errors (e.g., parse errors, crypto errors)
                if !is_retryable_error(&err) {
                    return Err(err);
                }

                last_error = err;

                // Check if we've exhausted retries (attempt is 1-indexed, so max_retries+1 is the last attempt)
                if attempt > max_retries {
                    warn!(
                        "Exhausted {} retries fetching public key for agent_id={}, version={}",
                        max_retries, agent_id, version
                    );
                    break;
                }

                // Calculate exponential backoff: 1s, 2s, 4s, ...
                let backoff_secs = 1u64 << (attempt - 1);
                warn!(
                    "Retry {}/{} for agent_id={}, version={} after {}s backoff",
                    attempt, max_retries, agent_id, version, backoff_secs
                );
                std::thread::sleep(std::time::Duration::from_secs(backoff_secs));
            }
        }
    }

    // Return the last error if all retries failed
    Err(last_error)
}

/// Determines if an error is retryable (network errors) or not (parse errors, 404s).
#[cfg(not(target_arch = "wasm32"))]
fn is_retryable_error(err: &JacsError) -> bool {
    matches!(err, JacsError::NetworkError(msg) if
        msg.contains("timed out") ||
        msg.contains("connect") ||
        msg.contains("DNS resolution") ||
        msg.contains("HTTP request") ||
        msg.contains("error status 5") // Retry on 5xx server errors
    )
}

/// Single attempt to fetch a public key from the remote key service.
#[cfg(not(target_arch = "wasm32"))]
fn fetch_public_key_attempt(
    url: &str,
    agent_id: &str,
    version: &str,
    policy: &crate::secure_fetch::SecureFetchPolicy,
) -> Result<PublicKeyInfo, JacsError> {
    let response = crate::secure_fetch::secure_get(url, "application/json", policy)?;

    // Handle response status
    let status = response.status;
    if status == reqwest::StatusCode::GONE {
        return Err(JacsError::TrustError(
            "Registry reports the exact key revoked or withdrawn (HTTP 410)".into(),
        ));
    }
    if status == reqwest::StatusCode::NOT_FOUND {
        return Err(JacsError::KeyNotFound {
            path: format!(
                "agent_id={}, version={} (not found in remote key service)",
                agent_id, version
            ),
        });
    }

    if !status.is_success() {
        return Err(JacsError::NetworkError(format!(
            "Remote key service returned error status {}: failed to fetch public key for agent '{}' version '{}'",
            status, agent_id, version
        )));
    }

    let value = jacs_core::strict_json::parse_strict_json_slice(&response.body)?;
    if value
        .get("jacs_id")
        .is_some_and(|id| id.as_str() != Some(agent_id))
        || value
            .get("version")
            .is_some_and(|found| found.as_str() != Some(version))
    {
        return Err(JacsError::ValidationError(
            "Registry response identity/version differs from exact request".into(),
        ));
    }
    decode_remote_key_response(&value)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_public_key_info_struct() {
        let info = PublicKeyInfo {
            public_key: vec![1, 2, 3, 4],
            algorithm: "ed25519".to_string(),
            hash: "abc123".to_string(),
        };
        assert_eq!(info.public_key, vec![1, 2, 3, 4]);
        assert_eq!(info.algorithm, "ed25519");
        assert_eq!(info.hash, "abc123");
    }

    #[test]
    fn test_public_key_info_clone() {
        let info = PublicKeyInfo {
            public_key: vec![1, 2, 3],
            algorithm: "ed25519".to_string(),
            hash: "xyz789".to_string(),
        };
        let cloned = info.clone();
        assert_eq!(info, cloned);
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod decode_tests {
        use super::*;

        #[test]
        fn test_decode_public_key_base64() {
            // Test raw Base64 decoding
            let key_bytes = vec![1, 2, 3, 4, 5, 6, 7, 8];
            let base64_encoded = base64::engine::general_purpose::STANDARD.encode(&key_bytes);

            let decoded = decode_public_key(&base64_encoded).unwrap();
            assert_eq!(decoded, key_bytes);
        }

        #[test]
        fn test_decode_public_key_base64_with_whitespace() {
            // Test Base64 with leading/trailing whitespace
            let key_bytes = vec![10, 20, 30, 40];
            let base64_encoded = format!(
                "  {}  ",
                base64::engine::general_purpose::STANDARD.encode(&key_bytes)
            );

            let decoded = decode_public_key(&base64_encoded).unwrap();
            assert_eq!(decoded, key_bytes);
        }

        #[test]
        fn test_decode_public_key_pem_ed25519() {
            // Test PEM-encoded public key with valid Base64
            // This is a real Ed25519 public key ASN.1 structure
            let pem = r#"-----BEGIN PUBLIC KEY-----
MCowBQYDK2VwAyEAGb9bTBTn3X0IA4i+S6KAHA==
-----END PUBLIC KEY-----"#;

            let result = decode_public_key(pem);
            assert!(result.is_ok(), "Failed to decode PEM: {:?}", result.err());
            let decoded = result.unwrap();
            // Just verify we got non-empty bytes back
            assert!(!decoded.is_empty());
        }

        #[test]
        fn test_decode_public_key_pem_multiline() {
            // Test PEM with multiple lines of Base64 content
            let pem = r#"-----BEGIN PUBLIC KEY-----
AQAB
CDEF
-----END PUBLIC KEY-----"#;

            let result = decode_public_key(pem);
            assert!(result.is_ok());
        }

        #[test]
        fn test_decode_public_key_invalid_pem_no_end() {
            let pem = "-----BEGIN PUBLIC KEY-----\nAQAB\n";

            let result = decode_public_key(pem);
            assert!(result.is_err());
            match result.unwrap_err() {
                JacsError::CryptoError(msg) => {
                    assert!(msg.contains("END marker"), "Error: {}", msg);
                }
                other => panic!("Expected CryptoError, got: {:?}", other),
            }
        }

        #[test]
        fn test_decode_public_key_invalid_base64() {
            let invalid = "not-valid-base64!!!";

            let result = decode_public_key(invalid);
            assert!(result.is_err());
            match result.unwrap_err() {
                JacsError::CryptoError(msg) => {
                    assert!(msg.contains("base64"), "Error: {}", msg);
                }
                other => panic!("Expected CryptoError, got: {:?}", other),
            }
        }

        #[test]
        fn test_decode_pem_public_key_empty_content() {
            let pem = "-----BEGIN PUBLIC KEY----------END PUBLIC KEY-----";

            let result = decode_pem_public_key(pem);
            assert!(result.is_err());
            match result.unwrap_err() {
                JacsError::CryptoError(msg) => {
                    assert!(msg.contains("no content"), "Error: {}", msg);
                }
                other => panic!("Expected CryptoError, got: {:?}", other),
            }
        }

        #[test]
        fn test_is_retryable_error_timeout() {
            let err = JacsError::NetworkError("Request timed out after 30s".to_string());
            assert!(is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_connect() {
            let err = JacsError::NetworkError("Failed to connect to server".to_string());
            assert!(is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_http_request() {
            let err = JacsError::NetworkError("HTTP request failed".to_string());
            assert!(is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_5xx() {
            let err = JacsError::NetworkError("error status 503".to_string());
            assert!(is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_not_retryable_parse() {
            let err = JacsError::NetworkError("Failed to parse JSON response".to_string());
            assert!(!is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_retries_dns_failures() {
            let err = JacsError::NetworkError(
                "DNS resolution for 'keys.example' failed: name not found".to_string(),
            );
            assert!(is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_not_retryable_key_not_found() {
            let err = JacsError::KeyNotFound {
                path: "test".to_string(),
            };
            assert!(!is_retryable_error(&err));
        }

        #[test]
        fn test_is_retryable_error_not_retryable_crypto() {
            let err = JacsError::CryptoError("Invalid key format".to_string());
            assert!(!is_retryable_error(&err));
        }
    }

    #[cfg(not(target_arch = "wasm32"))]
    mod http_tests {
        use super::*;
        use serial_test::serial;

        #[test]
        #[serial(jacs_env)]
        fn test_resolve_keys_base_url_defaults_to_hai_root() {
            // SAFETY: This test is isolated and restores environment afterwards.
            unsafe {
                std::env::remove_var("JACS_KEYS_BASE_URL");
                std::env::remove_var("HAI_KEYS_BASE_URL");
            }

            let resolved = resolve_keys_base_url();
            assert_eq!(resolved, "https://hai.ai");
        }

        #[test]
        #[serial(jacs_env)]
        fn test_resolve_keys_base_url_prefers_jacs_over_hai_alias() {
            // SAFETY: This test is isolated and restores environment afterwards.
            unsafe {
                std::env::set_var("HAI_KEYS_BASE_URL", "https://legacy.example");
                std::env::set_var("JACS_KEYS_BASE_URL", "https://preferred.example");
            }

            let resolved = resolve_keys_base_url();

            // SAFETY: Restore env vars for other tests.
            unsafe {
                std::env::remove_var("JACS_KEYS_BASE_URL");
                std::env::remove_var("HAI_KEYS_BASE_URL");
            }

            assert_eq!(resolved, "https://preferred.example");
        }

        #[test]
        fn test_build_remote_key_lookup_url_trims_trailing_slash() {
            let url = build_remote_key_lookup_url(
                "https://hai.ai/",
                "550e8400-e29b-41d4-a716-446655440000",
                "550e8400-e29b-41d4-a716-446655440001",
            );
            assert_eq!(
                url,
                "https://hai.ai/jacs/v1/agents/550e8400-e29b-41d4-a716-446655440000/keys/550e8400-e29b-41d4-a716-446655440001"
            );
        }

        #[test]
        fn test_is_key_url_in_policy_allows_https() {
            assert!(is_key_url_in_policy("https://hai.ai/jacs/v1/agents"));
            assert!(is_key_url_in_policy("https://evil.example/jacs/v1/agents"));
        }

        #[test]
        fn test_is_key_url_in_policy_allows_loopback_http() {
            assert!(is_key_url_in_policy("http://localhost:8080/jacs/v1/agents"));
            assert!(is_key_url_in_policy("http://127.0.0.1/jacs/v1/agents"));
            assert!(is_key_url_in_policy("http://127.0.0.1/k"));
            assert!(is_key_url_in_policy("http://[::1]/k"));
        }

        #[test]
        fn test_is_key_url_in_policy_rejects_loopback_prefix_bypass() {
            assert!(!is_key_url_in_policy("http://localhost.evil.com"));
            assert!(!is_key_url_in_policy("http://127.0.0.1.evil.com"));
            assert!(!is_key_url_in_policy("http://localhost.attacker.com:80/x"));
        }

        #[test]
        fn test_off_policy_redirect_target_rejected() {
            assert!(!is_key_url_in_policy("http://evil.example/jacs/v1/agents"));
            assert!(!is_key_url_in_policy("ftp://evil.example/jacs/v1/agents"));
            assert!(!is_key_url_in_policy("ftp://localhost/x"));
            assert!(!is_key_url_in_policy("file:///etc/passwd"));
            assert!(!is_key_url_in_policy("not a url"));
        }

        #[test]
        fn test_read_body_capped_reads_small_body() {
            let result = crate::secure_fetch::read_body_capped(
                std::io::Cursor::new(b"small body".to_vec()),
                64,
            )
            .unwrap();
            assert_eq!(result, b"small body".to_vec());
        }

        #[test]
        fn test_read_body_capped_rejects_oversized() {
            let result =
                crate::secure_fetch::read_body_capped(std::io::Cursor::new(vec![0u8; 100]), 64);

            assert!(result.is_err());
            match result.unwrap_err() {
                JacsError::NetworkError(msg) => {
                    assert!(
                        msg.contains("exceeded maximum allowed size"),
                        "Error: {}",
                        msg
                    );
                }
                other => panic!("Expected NetworkError, got: {:?}", other),
            }
        }

        #[test]
        fn test_read_body_capped_allows_exact_cap() {
            let body = vec![0u8; 64];
            let result =
                crate::secure_fetch::read_body_capped(std::io::Cursor::new(body.clone()), 64)
                    .unwrap();
            assert_eq!(result, body);
        }

        #[test]
        #[serial(jacs_env)]
        fn test_fetch_public_key_invalid_url() {
            // Set an invalid base URL to test error handling
            // Disable retries for faster test execution
            // SAFETY: This test is run in isolation and the env var is cleaned up after
            unsafe {
                std::env::set_var("JACS_ALLOW_REMOTE_KEY_FETCH", "true");
                std::env::set_var("JACS_KEYS_BASE_URL", "http://localhost:1");
                std::env::set_var("JACS_KEY_FETCH_RETRIES", "0");
            }

            let result = fetch_remote_public_key(
                "550e8400-e29b-41d4-a716-446655440000",
                "550e8400-e29b-41d4-a716-446655440001",
            );

            // Clean up first to ensure it happens even if assertions fail
            unsafe {
                std::env::remove_var("JACS_ALLOW_REMOTE_KEY_FETCH");
                std::env::remove_var("JACS_KEYS_BASE_URL");
                std::env::remove_var("JACS_KEY_FETCH_RETRIES");
            }

            // Should fail with network error (connection refused)
            assert!(result.is_err());
            let err = result.unwrap_err();
            match err {
                JacsError::NetworkError(msg) => {
                    assert!(
                        msg.contains("connect") || msg.contains("failed") || msg.contains("HTTP"),
                        "Expected connection error, got: {}",
                        msg
                    );
                }
                other => panic!("Expected NetworkError, got: {:?}", other),
            }
        }

        #[test]
        #[serial(jacs_env)]
        fn test_fetch_public_key_default_url() {
            // Verify default URL is used when env var is not set
            // Disable retries for faster test execution
            // SAFETY: This test is run in isolation
            unsafe {
                std::env::set_var("JACS_ALLOW_REMOTE_KEY_FETCH", "true");
                std::env::remove_var("JACS_KEYS_BASE_URL");
                std::env::remove_var("HAI_KEYS_BASE_URL");
                std::env::set_var("JACS_KEY_FETCH_RETRIES", "0");
            }

            // This will fail (no server), but we can verify it attempted the right URL
            let result = fetch_remote_public_key(
                "550e8400-e29b-41d4-a716-446655440000",
                "550e8400-e29b-41d4-a716-446655440001",
            );

            // Clean up
            unsafe {
                std::env::remove_var("JACS_ALLOW_REMOTE_KEY_FETCH");
                std::env::remove_var("JACS_KEY_FETCH_RETRIES");
            }

            assert!(result.is_err());
            // The error should be network-related (DNS or connection)
            match result.unwrap_err() {
                JacsError::NetworkError(_) | JacsError::KeyNotFound { .. } => {
                    // Expected - either network error or 404
                }
                other => panic!("Expected NetworkError or KeyNotFound, got: {:?}", other),
            }
        }

        #[test]
        #[serial(jacs_env)]
        fn test_fetch_public_key_retries_env_var() {
            // Test that JACS_KEY_FETCH_RETRIES is respected
            // SAFETY: This test is run in isolation
            unsafe {
                std::env::set_var("JACS_ALLOW_REMOTE_KEY_FETCH", "true");
                std::env::set_var("JACS_KEY_FETCH_RETRIES", "1");
                std::env::set_var("JACS_KEYS_BASE_URL", "http://localhost:1");
            }

            let start = std::time::Instant::now();
            let _ = fetch_remote_public_key(
                "550e8400-e29b-41d4-a716-446655440000",
                "550e8400-e29b-41d4-a716-446655440001",
            );
            let elapsed = start.elapsed();

            // Clean up
            unsafe {
                std::env::remove_var("JACS_ALLOW_REMOTE_KEY_FETCH");
                std::env::remove_var("JACS_KEY_FETCH_RETRIES");
                std::env::remove_var("JACS_KEYS_BASE_URL");
            }

            // With 1 retry and 1s backoff, should take at least 1 second
            // but less than what 3 retries would take (1+2+4=7s)
            assert!(
                elapsed >= std::time::Duration::from_millis(900),
                "Expected at least ~1s for 1 retry, got {:?}",
                elapsed
            );
            assert!(
                elapsed < std::time::Duration::from_secs(5),
                "Should not take as long as 3 retries, got {:?}",
                elapsed
            );
        }
    }
}
