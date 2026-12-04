//! WebLocalStorage helpers for `@hai.ai/jacs-wasm` (Task 017).
//!
//! Browser callers persist encrypted key material and signed documents via
//! `window.localStorage`. This module wraps the raw `web-sys` API behind a
//! strict policy:
//!
//! - **Every** key is namespaced with the `jacs:` prefix internally. JS-
//!   facing key strings are passed through verbatim and the prefix is
//!   added/stripped at the boundary.
//! - **No** call ever writes a payload containing the literal string
//!   `BEGIN PRIVATE KEY` (PEM private blocks) or a top-level `"password"`
//!   JSON property. That guard is a defense-in-depth tripwire — not a
//!   security boundary, since browser memory is JS-accessible by design
//!   (PRD §3.1) — and is the load-bearing check for the secret-leak walk
//!   test in §5.4.
//! - Errors map to a stable `{ code, message }` JSON shape, identical to
//!   the `CoreError` wire contract. Codes used: `RefusedPayload`,
//!   `StorageUnavailable`, `QuotaExceeded`, `KeyNotFound`.
//!
//! The JS-facing module name is `localStore`; the hand-written TypeScript
//! wrapper in `jacs-wasm/index.ts` (Task 020) assembles the free
//! functions exported here under that object so callers write
//! `localStore.saveDocument(...)`.

use serde::Serialize;
use serde::ser::SerializeStruct;
use wasm_bindgen::prelude::*;

/// Prefix prepended to every JS-facing key before it touches
/// `window.localStorage`. `clear_all()` only removes keys carrying this
/// prefix so we never trample on host-app state stored under different
/// namespaces.
pub const JACS_LOCAL_STORE_PREFIX: &str = "jacs:";

/// PEM marker that flags a private-key block. We refuse to persist any
/// payload that contains this literal substring.
const PEM_PRIVATE_KEY_MARKER: &str = "BEGIN PRIVATE KEY";

// ---------------------------------------------------------------------------
// Error type — stable `{ code, message }` wire shape.
// ---------------------------------------------------------------------------

/// Error returned by every `local_store` operation. Serializes to the same
/// `{ code, message }` JSON shape as `jacs_core::CoreError` so JS callers
/// can `try { … } catch (e) { JSON.parse(e.message).code }` uniformly
/// across the API.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LocalStoreError {
    /// Payload was rejected because it contained plaintext material that
    /// is never allowed in `localStorage` (PEM private-key block or
    /// top-level `"password"` field).
    RefusedPayload(String),
    /// `window.localStorage` is not available (no `window`, private mode
    /// denial, sandboxed iframe, …).
    StorageUnavailable(String),
    /// `setItem` raised `QuotaExceededError`.
    QuotaExceeded(String),
    /// Requested key is not present.
    KeyNotFound(String),
}

impl LocalStoreError {
    /// Stable wire code (the `code` field of the serialized payload).
    pub fn code(&self) -> &'static str {
        match self {
            LocalStoreError::RefusedPayload(_) => "RefusedPayload",
            LocalStoreError::StorageUnavailable(_) => "StorageUnavailable",
            LocalStoreError::QuotaExceeded(_) => "QuotaExceeded",
            LocalStoreError::KeyNotFound(_) => "KeyNotFound",
        }
    }

    fn message(&self) -> &str {
        match self {
            LocalStoreError::RefusedPayload(m)
            | LocalStoreError::StorageUnavailable(m)
            | LocalStoreError::QuotaExceeded(m)
            | LocalStoreError::KeyNotFound(m) => m,
        }
    }
}

impl Serialize for LocalStoreError {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        let mut s = serializer.serialize_struct("LocalStoreError", 2)?;
        s.serialize_field("code", self.code())?;
        s.serialize_field("message", self.message())?;
        s.end()
    }
}

impl std::fmt::Display for LocalStoreError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code(), self.message())
    }
}

impl std::error::Error for LocalStoreError {}

/// Convert a [`LocalStoreError`] into a `JsError` carrying the same JSON
/// `{ code, message }` payload. JS callers dispatch on
/// `JSON.parse(e.message).code`.
fn err_to_js(err: LocalStoreError) -> JsError {
    crate::json_error_to_js(&err, err.code(), err.message())
}

// ---------------------------------------------------------------------------
// Payload validation — load-bearing defense-in-depth check (PRD §5.4).
// ---------------------------------------------------------------------------

/// Refuse a payload that obviously carries plaintext secret material:
///
/// 1. Any PEM private-key block (literal substring `BEGIN PRIVATE KEY`).
/// 2. A JSON value containing any object key named `password`,
///    `passphrase`, or `secret` (case-insensitive on the key name) at
///    **any** depth — the walk is recursive so a nested credential is
///    refused too.
///
/// This is **not** a security boundary — browser memory is JS-accessible —
/// it is a tripwire so a caller who accidentally hands us a password or a
/// PEM private block surfaces a `RefusedPayload` error immediately instead
/// of silently persisting plaintext. The secret-leak walk test (PRD §5.4)
/// exercises this contract.
const PEM_PRIVATE_KEY_MARKERS: &[&str] = &[
    PEM_PRIVATE_KEY_MARKER,
    "BEGIN EC PRIVATE KEY",
    "BEGIN RSA PRIVATE KEY",
    "BEGIN OPENSSH PRIVATE KEY",
    "BEGIN DSA PRIVATE KEY",
];

fn find_pem_private_key_marker(payload: &str) -> Option<&'static str> {
    PEM_PRIVATE_KEY_MARKERS
        .iter()
        .copied()
        .find(|marker| payload.contains(marker))
}

fn looks_like_der_private_key(bytes: &[u8]) -> bool {
    // ASN.1 SEQUENCE (0x30) followed by length and INTEGER 0 or 1 (PKCS#8
    // PrivateKeyInfo or SEC1 ECPrivateKey).
    if bytes.len() < 16 || bytes[0] != 0x30 {
        return false;
    }
    let header_len = if bytes[1] & 0x80 == 0 {
        2
    } else {
        let len_octets = (bytes[1] & 0x7f) as usize;
        if len_octets == 0 || len_octets > 4 || bytes.len() < 2 + len_octets + 3 {
            return false;
        }
        2 + len_octets
    };
    bytes
        .get(header_len..header_len + 3)
        .is_some_and(|v| v == [0x02, 0x01, 0x00] || v == [0x02, 0x01, 0x01])
}

pub fn validate_no_plaintext_secrets(payload: &str) -> Result<(), LocalStoreError> {
    if let Some(marker) = find_pem_private_key_marker(payload) {
        return Err(LocalStoreError::RefusedPayload(format!(
            "payload contains '{}' — refusing to persist a PEM private key in localStorage",
            marker
        )));
    }
    let trimmed = payload.trim_start();
    let looks_json = trimmed.starts_with('{') || trimmed.starts_with('[');
    match jacs_core::strict_json::parse_strict_json(payload) {
        Ok(value) => {
            if let Some(found) = find_credential_key(&value) {
                return Err(LocalStoreError::RefusedPayload(format!(
                    "payload contains a '{}' field at JSON path '{}' — refusing to persist what looks like a plaintext credential in localStorage",
                    found.matched_key, found.json_pointer
                )));
            }
        }
        Err(err) if looks_json => {
            return Err(LocalStoreError::RefusedPayload(format!(
                "refusing to persist malformed or duplicate-key JSON payload in localStorage: {}",
                err
            )));
        }
        Err(_) => {}
    }
    Ok(())
}

/// JSON keys we treat as credential-shaped (case-insensitive match).
const CREDENTIAL_KEY_NAMES: &[&str] = &[
    "password",
    "passphrase",
    "secret",
    "privatekey",
    "private_key",
    "recoverycode",
    "recovery_code",
    "transfercode",
    "transfer_code",
];

/// Result of a credential-key walk — the key name we matched and the
/// JSON Pointer (RFC 6901) of where we found it.
struct CredentialMatch {
    matched_key: String,
    json_pointer: String,
}

/// Walk `value` recursively, returning the first object key whose name
/// matches any of [`CREDENTIAL_KEY_NAMES`] (case-insensitive).
fn find_credential_key(value: &serde_json::Value) -> Option<CredentialMatch> {
    walk(value, String::new())
}

fn walk(value: &serde_json::Value, pointer: String) -> Option<CredentialMatch> {
    match value {
        serde_json::Value::Object(map) => {
            if map.get("code").and_then(|v| v.as_str()).is_some()
                && (map.contains_key("materialJson") || map.contains_key("material_json"))
            {
                return Some(CredentialMatch {
                    matched_key: "code".to_string(),
                    json_pointer: format!("{}/code", pointer),
                });
            }
            for (key, child) in map {
                if CREDENTIAL_KEY_NAMES
                    .iter()
                    .any(|k| key.eq_ignore_ascii_case(k))
                {
                    return Some(CredentialMatch {
                        matched_key: key.clone(),
                        json_pointer: format!("{}/{}", pointer, escape_pointer_segment(key)),
                    });
                }
                if let Some(found) = walk(
                    child,
                    format!("{}/{}", pointer, escape_pointer_segment(key)),
                ) {
                    return Some(found);
                }
            }
            None
        }
        serde_json::Value::Array(arr) => {
            for (idx, child) in arr.iter().enumerate() {
                if let Some(found) = walk(child, format!("{}/{}", pointer, idx)) {
                    return Some(found);
                }
            }
            None
        }
        _ => None,
    }
}

/// Escape a JSON Pointer segment per RFC 6901 §4: `~` → `~0`, `/` → `~1`.
fn escape_pointer_segment(segment: &str) -> String {
    segment.replace('~', "~0").replace('/', "~1")
}

// ---------------------------------------------------------------------------
// Encrypted-material shape check — load-bearing for `save_encrypted_agent`
// (Issue 004 / Task 029). Requires an `encrypted_private_key` field carrying a
// `jacs-core`-validated V2 JSON encrypted private-key envelope (either inline
// JSON object, base64-encoded UTF-8 JSON, or byte-array UTF-8 JSON). Raw
// private keys, ASN.1 DER keys, PEM blocks, and unauthenticated binary blobs
// are refused as `RefusedPayload` to enforce PRD §3.1.
// ---------------------------------------------------------------------------

/// Lower bound in decoded bytes below which an `encrypted_private_key` payload
/// is immediately rejected before UTF-8/JSON parsing (fast-rejects bare 32-byte
/// raw private keys).
const MIN_ENVELOPE_BYTES: usize = 16 + 12 + 16;

/// Maximum base64 length fast-rejected as looking like a bare raw key
/// (32-byte key = 44 chars; 64-byte key = 88 chars; V2 JSON envelopes are
/// always substantially longer).
const MAX_RAW_KEY_BASE64_LEN: usize = 88;

/// Validate that the JSON payload looks like an `AgentMaterial` blob
/// carrying a recognized encrypted-key envelope. Returns
/// [`LocalStoreError::RefusedPayload`] if the `encrypted_private_key`
/// field is missing, is shaped like a raw key, or otherwise does not
/// match a known envelope.
///
/// Called only from [`save_encrypted_agent`]; `save_document` keeps the
/// lighter `validate_no_plaintext_secrets` check because signed
/// documents do not carry key material.
pub fn validate_encrypted_material_shape(payload: &str) -> Result<(), LocalStoreError> {
    let value: serde_json::Value =
        jacs_core::strict_json::parse_strict_json(payload).map_err(|e| {
            LocalStoreError::RefusedPayload(format!(
                "expected JSON-shaped AgentMaterial blob: {}",
                e
            ))
        })?;
    let obj = value.as_object().ok_or_else(|| {
        LocalStoreError::RefusedPayload(
            "expected JSON object (AgentMaterial); got non-object".into(),
        )
    })?;
    let enc = obj.get("encrypted_private_key").ok_or_else(|| {
        LocalStoreError::RefusedPayload(
            "AgentMaterial missing 'encrypted_private_key' field".into(),
        )
    })?;
    if let Some(pk_val) = obj.get("public_key") {
        reject_plaintext_secret_in_public_key(pk_val)?;
    }
    is_recognized_envelope(enc)
}

/// Defense-in-depth check ensuring a caller did not accidentally place a raw
/// private key (e.g., 96-byte RFC 10073 `sk`, 115-byte PKCS#8 DER, 48-byte P-384
/// scalar, 4896-byte ML-DSA-87 secret, or PEM/base64url/hex/JWK private key)
/// into `public_key` while supplying valid ciphertext in `encrypted_private_key`.
fn reject_plaintext_secret_in_public_key(value: &serde_json::Value) -> Result<(), LocalStoreError> {
    let raw: zeroize::Zeroizing<Vec<u8>> = match value {
        serde_json::Value::Array(arr) => {
            let mut out = zeroize::Zeroizing::new(Vec::with_capacity(arr.len()));
            for v in arr {
                let Some(byte) = v.as_u64().and_then(|n| u8::try_from(n).ok()) else {
                    return Err(LocalStoreError::RefusedPayload(
                        "'public_key' byte-array contains non-byte entry".into(),
                    ));
                };
                out.push(byte);
            }
            out
        }
        serde_json::Value::String(s) => {
            if find_pem_private_key_marker(s).is_some() {
                return Err(LocalStoreError::RefusedPayload(
                    "'public_key' contains a plaintext PEM private key".into(),
                ));
            }
            let trimmed = s.trim();
            if trimmed.starts_with("-----BEGIN ") {
                if !trimmed.starts_with("-----BEGIN PUBLIC KEY-----")
                    || !trimmed.ends_with("-----END PUBLIC KEY-----")
                {
                    return Err(LocalStoreError::RefusedPayload(
                        "'public_key' PEM block must be a PUBLIC KEY block".into(),
                    ));
                }
                let body: String = trimmed
                    .lines()
                    .filter(|line| !line.starts_with("-----"))
                    .collect();
                use base64::Engine as _;
                let decoded = base64::engine::general_purpose::STANDARD
                    .decode(body.as_bytes())
                    .map(zeroize::Zeroizing::new)
                    .map_err(|_| {
                        LocalStoreError::RefusedPayload(
                            "'public_key' PEM body is not valid standard base64".into(),
                        )
                    })?;
                decoded
            } else {
                // Reject non-canonical encodings (whitespace-wrapped base64,
                // base64url with '-'/'_', hex-encoded secrets, or undecodable
                // strings) fail-closed instead of skipping secret inspection.
                if s.bytes().any(|b| b.is_ascii_whitespace()) {
                    return Err(LocalStoreError::RefusedPayload(
                        "'public_key' string must not contain whitespace outside PUBLIC KEY PEM"
                            .into(),
                    ));
                }
                use base64::Engine as _;
                if let Some(hex_bytes) = decode_hex_zeroizing(s)
                    && looks_like_unencrypted_secret_bytes(&hex_bytes)
                {
                    return Err(LocalStoreError::RefusedPayload(
                        "'public_key' hex string looks like an unencrypted private key".into(),
                    ));
                }
                // Check base64url explicitly so callers get a clear refusal even
                // before rejecting non-standard alphabet.
                if s.contains('-') || s.contains('_') {
                    for decoded in [
                        base64::engine::general_purpose::URL_SAFE_NO_PAD
                            .decode(s.as_bytes())
                            .ok(),
                        base64::engine::general_purpose::URL_SAFE
                            .decode(s.as_bytes())
                            .ok(),
                    ]
                    .into_iter()
                    .flatten()
                    .map(zeroize::Zeroizing::new)
                    {
                        if looks_like_unencrypted_secret_bytes(&decoded) {
                            return Err(LocalStoreError::RefusedPayload(
                                "'public_key' base64url string looks like an unencrypted private key"
                                    .into(),
                            ));
                        }
                    }
                    return Err(LocalStoreError::RefusedPayload(
                        "'public_key' must use canonical standard base64, not base64url".into(),
                    ));
                }
                // Standard base64 (require canonical standard base64; also inspect
                // unpadded standard base64 so unpadded secret keys cannot bypass).
                if let Ok(decoded) = base64::engine::general_purpose::STANDARD
                    .decode(s.as_bytes())
                    .map(zeroize::Zeroizing::new)
                {
                    decoded
                } else {
                    if let Ok(unpadded) = base64::engine::general_purpose::STANDARD_NO_PAD
                        .decode(s.as_bytes())
                        .map(zeroize::Zeroizing::new)
                        && looks_like_unencrypted_secret_bytes(&unpadded)
                    {
                        return Err(LocalStoreError::RefusedPayload(
                            "'public_key' unpadded base64 looks like an unencrypted private key"
                                .into(),
                        ));
                    }
                    return Err(LocalStoreError::RefusedPayload(
                        "'public_key' string is not valid canonical standard base64".into(),
                    ));
                }
            }
        }
        _ => {
            return Err(LocalStoreError::RefusedPayload(
                "'public_key' must be a byte array or canonical base64/PEM string".into(),
            ));
        }
    };
    if looks_like_unencrypted_secret_bytes(&raw) {
        return Err(LocalStoreError::RefusedPayload(
            "'public_key' looks like an unencrypted private key".into(),
        ));
    }
    if let Ok(text) = std::str::from_utf8(&raw)
        && find_pem_private_key_marker(text).is_some()
    {
        return Err(LocalStoreError::RefusedPayload(
            "'public_key' decodes to a plaintext PEM private key".into(),
        ));
    }
    Ok(())
}

fn decode_hex_zeroizing(s: &str) -> Option<zeroize::Zeroizing<Vec<u8>>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = zeroize::Zeroizing::new(Vec::with_capacity(s.len() / 2));
    for chunk in s.as_bytes().chunks_exact(2) {
        let hi = (chunk[0] as char).to_digit(16)? as u8;
        let lo = (chunk[1] as char).to_digit(16)? as u8;
        out.push((hi << 4) | lo);
    }
    Some(out)
}

/// Detect DER/PKCS#8 private keys, RFC 10073 composite private keys, and raw
/// private-key byte lengths that never correspond to any valid JACS public key.
fn looks_like_unencrypted_secret_bytes(raw: &[u8]) -> bool {
    looks_like_der_private_key(raw)
        || jacs_core::composite::CompositeMldsa87P384Signer::from_private_bytes(raw).is_ok()
        || jacs_core::composite::CompositeMldsa87P384Signer::from_pkcs8_der(raw).is_ok()
        || matches!(
            raw.len(),
            48   // raw P-384 scalar
            | 80 // ML-DSA-87 seed || P-384 scalar
            | 83 // Ed25519 PKCS#8 v2
            | 96 // RFC 10073 composite raw sk
            | 115 // RFC 10073 composite PKCS#8 DER
            | 128 // SLH-DSA-256s raw sk
            | 4896 // ML-DSA-87 expanded sk
            | 4928 // ML-DSA-87 seed + expanded sk
        )
}

fn validate_v2_envelope(bytes: &[u8]) -> Result<(), LocalStoreError> {
    jacs_core::envelope::validate_encrypted_private_key(bytes).map_err(|e| {
        LocalStoreError::RefusedPayload(format!(
            "'encrypted_private_key' failed V2 envelope validation: {}",
            e
        ))
    })
}

/// Validate that `decoded` is a strict V2 JSON encrypted private-key envelope
/// accepted by `jacs-core` (enforcing `jacsEncryptedPrivateKeyVersion == 2`,
/// `AES-256-GCM`, and Argon2id KDF parameter bounds). Raw binary blobs,
/// raw private keys (including 32B Ed25519, 64B/128B SLH-DSA, 4896B ML-DSA-87),
/// ASN.1 DER keys, and PEM private keys are rejected outright.
fn validate_decoded_envelope_bytes(decoded: &[u8]) -> Result<(), LocalStoreError> {
    if decoded.len() < MIN_ENVELOPE_BYTES {
        return Err(LocalStoreError::RefusedPayload(format!(
            "'encrypted_private_key' decoded to {} bytes — below the {}-byte minimum for an encrypted envelope",
            decoded.len(),
            MIN_ENVELOPE_BYTES
        )));
    }
    if looks_like_der_private_key(decoded) {
        return Err(LocalStoreError::RefusedPayload(
            "'encrypted_private_key' looks like an unencrypted ASN.1 DER private key".into(),
        ));
    }
    let text = std::str::from_utf8(decoded).map_err(|_| {
        LocalStoreError::RefusedPayload(
            "'encrypted_private_key' must be a valid V2 JSON encrypted envelope (refusing unauthenticated binary bytes)"
                .into(),
        )
    })?;
    if find_pem_private_key_marker(text).is_some() {
        return Err(LocalStoreError::RefusedPayload(
            "'encrypted_private_key' decodes to a plaintext PEM private key".into(),
        ));
    }
    validate_v2_envelope(decoded)
}

fn is_recognized_envelope(value: &serde_json::Value) -> Result<(), LocalStoreError> {
    match value {
        // V2 JSON envelope — must pass full `jacs-core` validation (version 2,
        // AES-256-GCM, bounded Argon2id `kdf`, salt, nonce, ciphertext).
        serde_json::Value::Object(_) => {
            let bytes = serde_json::to_vec(value).map_err(|e| {
                LocalStoreError::RefusedPayload(format!("serialize V2 envelope: {}", e))
            })?;
            validate_v2_envelope(&bytes)
        }
        serde_json::Value::Array(arr) => {
            let mut decoded = zeroize::Zeroizing::new(Vec::with_capacity(arr.len()));
            for v in arr {
                let Some(byte) = v.as_u64().and_then(|n| u8::try_from(n).ok()) else {
                    return Err(LocalStoreError::RefusedPayload(
                        "'encrypted_private_key' byte-array contains non-byte entry".into(),
                    ));
                };
                decoded.push(byte);
            }
            validate_decoded_envelope_bytes(&decoded)
        }
        serde_json::Value::String(s) => {
            use base64::Engine;
            if s.len() <= MAX_RAW_KEY_BASE64_LEN {
                return Err(LocalStoreError::RefusedPayload(format!(
                    "'encrypted_private_key' base64 string length {} is too short to be an encrypted envelope (looks like a raw key)",
                    s.len()
                )));
            }
            let decoded = zeroize::Zeroizing::new(
                base64::engine::general_purpose::STANDARD
                    .decode(s.as_bytes())
                    .or_else(|_| {
                        base64::engine::general_purpose::URL_SAFE_NO_PAD.decode(s.as_bytes())
                    })
                    .map_err(|e| {
                        LocalStoreError::RefusedPayload(format!(
                            "'encrypted_private_key' is not valid base64: {}",
                            e
                        ))
                    })?,
            );
            validate_decoded_envelope_bytes(&decoded)
        }
        _ => Err(LocalStoreError::RefusedPayload(
            "'encrypted_private_key' must be a valid V2 JSON encrypted envelope (object, base64, or byte array)"
                .into(),
        )),
    }
}

// ---------------------------------------------------------------------------
// Storage handle — thin wrapper around `web-sys::Storage`.
// ---------------------------------------------------------------------------

#[cfg(target_arch = "wasm32")]
fn storage_handle() -> Result<web_sys::Storage, LocalStoreError> {
    let window = web_sys::window()
        .ok_or_else(|| LocalStoreError::StorageUnavailable("no global `window` object".into()))?;
    window
        .local_storage()
        .map_err(|js_err| {
            LocalStoreError::StorageUnavailable(format!(
                "accessing localStorage threw: {}",
                js_error_summary(&js_err, "<unknown localStorage access failure>")
            ))
        })?
        .ok_or_else(|| LocalStoreError::StorageUnavailable("localStorage is null".into()))
}

#[cfg(not(target_arch = "wasm32"))]
fn storage_handle() -> Result<NativeStorage, LocalStoreError> {
    Ok(NativeStorage::shared())
}

// ---------------------------------------------------------------------------
// Native fallback — pure in-memory shim so the module compiles and is
// testable under `cargo test -p jacs-wasm` (no browser required). The
// behavior contract matches `web_sys::Storage` for the calls we use.
// ---------------------------------------------------------------------------

#[cfg(not(target_arch = "wasm32"))]
mod native_shim {
    use std::collections::BTreeMap;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    /// In-process stand-in for `web_sys::Storage`. Backed by a single
    /// process-wide `BTreeMap`; the entire surface area (`get_item`,
    /// `set_item`, `remove_item`, `length`, `key`, `clear`) mirrors the
    /// browser API for the calls `local_store` needs. Insertion-order
    /// iteration is matched by `BTreeMap`'s sorted iteration — not
    /// identical, but the public contract of `local_store` doesn't
    /// promise an order, only that every `jacs:`-prefixed key is visited
    /// at most once.
    pub struct NativeStorage;

    static BACKING: OnceLock<Mutex<BTreeMap<String, String>>> = OnceLock::new();

    fn map() -> &'static Mutex<BTreeMap<String, String>> {
        BACKING.get_or_init(|| Mutex::new(BTreeMap::new()))
    }

    fn lock_backing() -> Result<MutexGuard<'static, BTreeMap<String, String>>, String> {
        map()
            .lock()
            .map_err(|_| "native storage mutex poisoned".to_string())
    }

    impl NativeStorage {
        pub fn shared() -> Self {
            // Initialize the backing map lazily; calling `map()` ensures
            // the OnceLock is populated. The handle itself is zero-sized.
            let _ = map();
            Self
        }

        pub fn set_item(&self, key: &str, value: &str) -> Result<(), String> {
            lock_backing()?.insert(key.to_string(), value.to_string());
            Ok(())
        }

        pub fn get_item(&self, key: &str) -> Result<Option<String>, String> {
            Ok(lock_backing()?.get(key).cloned())
        }

        pub fn remove_item(&self, key: &str) -> Result<(), String> {
            lock_backing()?.remove(key);
            Ok(())
        }

        pub fn length(&self) -> Result<u32, String> {
            Ok(lock_backing()?.len() as u32)
        }

        pub fn key(&self, index: u32) -> Result<Option<String>, String> {
            Ok(lock_backing()?.keys().nth(index as usize).cloned())
        }

        /// Test helper — wipe the shared map. Not part of the public
        /// `local_store` surface (browser code calls `clear_all` which
        /// preserves non-`jacs:` keys); used by `cargo test` to reset
        /// state between cases.
        #[allow(dead_code)]
        pub fn reset_for_tests(&self) {
            if let Ok(mut guard) = map().lock() {
                guard.clear();
            }
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
use native_shim::NativeStorage;

#[cfg(target_arch = "wasm32")]
type StorageBackend = web_sys::Storage;
#[cfg(not(target_arch = "wasm32"))]
type StorageBackend = NativeStorage;

#[cfg(target_arch = "wasm32")]
fn map_unavailable(js_err: JsValue, fallback: &str) -> LocalStoreError {
    LocalStoreError::StorageUnavailable(js_error_summary(&js_err, fallback))
}

// Helper layer so the module body can call the same methods regardless of
// target. The two shapes use the same method names; this keeps the
// implementation single-sourced.
#[cfg(not(target_arch = "wasm32"))]
fn storage_set_item(s: &NativeStorage, key: &str, value: &str) -> Result<(), LocalStoreError> {
    s.set_item(key, value)
        .map_err(LocalStoreError::QuotaExceeded)
}

#[cfg(target_arch = "wasm32")]
fn storage_set_item(s: &web_sys::Storage, key: &str, value: &str) -> Result<(), LocalStoreError> {
    s.set_item(key, value).map_err(|js_err| {
        let message = js_error_summary(&js_err, "<unknown setItem failure>");
        // QuotaExceededError surfaces with that name in the message on
        // every browser we target. If the message mentions quota / 22 /
        // QuotaExceededError, classify as `QuotaExceeded`; otherwise
        // surface as a generic `StorageUnavailable`.
        if is_quota_exceeded_error(&message) {
            LocalStoreError::QuotaExceeded(message)
        } else {
            LocalStoreError::StorageUnavailable(message)
        }
    })
}

#[cfg(not(target_arch = "wasm32"))]
fn storage_get_item(s: &NativeStorage, key: &str) -> Result<Option<String>, LocalStoreError> {
    s.get_item(key).map_err(LocalStoreError::StorageUnavailable)
}

#[cfg(target_arch = "wasm32")]
fn storage_get_item(s: &web_sys::Storage, key: &str) -> Result<Option<String>, LocalStoreError> {
    s.get_item(key)
        .map_err(|js_err| map_unavailable(js_err, "<unknown getItem failure>"))
}

#[cfg(not(target_arch = "wasm32"))]
fn storage_remove_item(s: &NativeStorage, key: &str) -> Result<(), LocalStoreError> {
    s.remove_item(key)
        .map_err(LocalStoreError::StorageUnavailable)
}

#[cfg(target_arch = "wasm32")]
fn storage_remove_item(s: &web_sys::Storage, key: &str) -> Result<(), LocalStoreError> {
    s.remove_item(key)
        .map_err(|js_err| map_unavailable(js_err, "<unknown removeItem failure>"))
}

#[cfg(not(target_arch = "wasm32"))]
fn storage_length(s: &NativeStorage) -> Result<u32, LocalStoreError> {
    s.length().map_err(LocalStoreError::StorageUnavailable)
}

#[cfg(target_arch = "wasm32")]
fn storage_length(s: &web_sys::Storage) -> Result<u32, LocalStoreError> {
    s.length()
        .map_err(|js_err| map_unavailable(js_err, "<unknown length failure>"))
}

#[cfg(not(target_arch = "wasm32"))]
fn storage_key_at(s: &NativeStorage, index: u32) -> Result<Option<String>, LocalStoreError> {
    s.key(index).map_err(LocalStoreError::StorageUnavailable)
}

#[cfg(target_arch = "wasm32")]
fn storage_key_at(s: &web_sys::Storage, index: u32) -> Result<Option<String>, LocalStoreError> {
    s.key(index)
        .map_err(|js_err| map_unavailable(js_err, "<unknown key failure>"))
}

#[cfg(target_arch = "wasm32")]
fn js_error_summary(js_err: &JsValue, fallback: &str) -> String {
    if let Some(message) = js_err.as_string() {
        return message;
    }

    let name = js_string_property(js_err, "name");
    let message = js_string_property(js_err, "message");
    let code = js_string_property(js_err, "code").or_else(|| js_number_property(js_err, "code"));

    match (name, message, code) {
        (Some(name), Some(message), Some(code)) => {
            format!("{name}: {message} (code {code})")
        }
        (Some(name), Some(message), None) => format!("{name}: {message}"),
        (Some(name), None, Some(code)) => format!("{name} (code {code})"),
        (Some(name), None, None) => name,
        (None, Some(message), Some(code)) => format!("{message} (code {code})"),
        (None, Some(message), None) => message,
        (None, None, Some(code)) => format!("code {code}"),
        (None, None, None) => fallback.to_string(),
    }
}

#[cfg(target_arch = "wasm32")]
fn js_string_property(js_err: &JsValue, property: &str) -> Option<String> {
    js_sys::Reflect::get(js_err, &JsValue::from_str(property))
        .ok()
        .and_then(|value| value.as_string())
        .filter(|value| !value.is_empty())
}

#[cfg(target_arch = "wasm32")]
fn js_number_property(js_err: &JsValue, property: &str) -> Option<String> {
    js_sys::Reflect::get(js_err, &JsValue::from_str(property))
        .ok()
        .and_then(|value| value.as_f64())
        .map(|value| {
            if value.fract() == 0.0 {
                format!("{}", value as i64)
            } else {
                value.to_string()
            }
        })
}

#[cfg(target_arch = "wasm32")]
fn is_quota_exceeded_error(message: &str) -> bool {
    let lower = message.to_ascii_lowercase();
    lower.contains("quota")
        || lower.contains("quotaexceeded")
        || lower.contains("ns_error_dom_quota_reached")
        || message.contains("22")
}

// ---------------------------------------------------------------------------
// Public free functions — JS callers consume these via the `localStore`
// TypeScript wrapper assembled in `index.ts` (Task 020).
// ---------------------------------------------------------------------------

/// Persist an encrypted-agent material blob under `key`. Caller must have
/// produced `material_json` via `coreAgent.exportEncryptedMaterial(...)`
/// (or equivalent). This helper:
///
/// 1. Runs the credential-key tripwire ([`validate_no_plaintext_secrets`])
///    on the payload.
/// 2. Requires the payload to parse as an `AgentMaterial` blob whose
///    `encrypted_private_key` field is a recognized envelope shape
///    ([`validate_encrypted_material_shape`]). This is the load-bearing
///    check for the "localStorage never receives a raw private key"
///    guarantee in PRD §3.1.
pub fn save_encrypted_agent(key: &str, material_json: &str) -> Result<(), LocalStoreError> {
    validate_no_plaintext_secrets(material_json)?;
    validate_encrypted_material_shape(material_json)?;
    let storage = storage_handle()?;
    storage_set_item(&storage, &namespaced(key), material_json)
}

/// Load an encrypted-agent material blob, or return `None` if the key is
/// absent.
pub fn load_encrypted_agent(key: &str) -> Result<Option<String>, LocalStoreError> {
    let storage = storage_handle()?;
    storage_get_item(&storage, &namespaced(key))
}

/// Persist a signed JACS document under `key`. Refuses payloads matching
/// the plaintext-secret tripwire (defense-in-depth).
pub fn save_document(key: &str, signed_json: &str) -> Result<(), LocalStoreError> {
    validate_no_plaintext_secrets(signed_json)?;
    let storage = storage_handle()?;
    storage_set_item(&storage, &namespaced(key), signed_json)
}

/// Load a signed JACS document, or return `None` if the key is absent.
pub fn load_document(key: &str) -> Result<Option<String>, LocalStoreError> {
    let storage = storage_handle()?;
    storage_get_item(&storage, &namespaced(key))
}

fn collect_jacs_raw_keys(storage: &StorageBackend) -> Result<Vec<String>, LocalStoreError> {
    let len = storage_length(storage)?;
    let mut keys = Vec::new();
    for i in 0..len {
        if let Some(raw_key) = storage_key_at(storage, i)?
            && raw_key.starts_with(JACS_LOCAL_STORE_PREFIX)
        {
            keys.push(raw_key);
        }
    }
    Ok(keys)
}

/// List every JS-facing key currently stored under the `jacs:` namespace.
/// If `prefix` is supplied, the JS-facing prefix is matched against the
/// returned (post-strip) keys; otherwise every key is returned.
pub fn list_keys(prefix: Option<&str>) -> Result<Vec<String>, LocalStoreError> {
    let storage = storage_handle()?;
    Ok(collect_jacs_raw_keys(&storage)?
        .into_iter()
        .filter_map(|raw_key| {
            let js_key = raw_key.strip_prefix(JACS_LOCAL_STORE_PREFIX)?;
            prefix
                .is_none_or(|p| js_key.starts_with(p))
                .then(|| js_key.to_string())
        })
        .collect())
}

/// Remove the entry stored under `key`. Returns
/// [`LocalStoreError::KeyNotFound`] if the entry was not present (this
/// makes the call observably idempotent — callers who do not care can
/// match on the code and ignore it).
pub fn remove(key: &str) -> Result<(), LocalStoreError> {
    let storage = storage_handle()?;
    let ns_key = namespaced(key);
    let existed = storage_get_item(&storage, &ns_key)?.is_some();
    if !existed {
        return Err(LocalStoreError::KeyNotFound(format!(
            "no entry for key '{}'",
            key
        )));
    }
    storage_remove_item(&storage, &ns_key)
}

/// Remove every entry under the `jacs:` namespace. Keys that do not carry
/// the prefix are left untouched (host-app state survives — PRD §3.1).
pub fn clear_all() -> Result<(), LocalStoreError> {
    let storage = storage_handle()?;
    // Walk twice: first collect the matching raw keys (we cannot remove
    // while iterating because `length` / `key(i)` reshuffle), then delete.
    for raw_key in collect_jacs_raw_keys(&storage)? {
        storage_remove_item(&storage, &raw_key)?;
    }
    Ok(())
}

fn namespaced(key: &str) -> String {
    format!("{}{}", JACS_LOCAL_STORE_PREFIX, key)
}

// ---------------------------------------------------------------------------
// wasm-bindgen exports — JS-facing names are `localStoreXxx` so the
// hand-written TypeScript wrapper (`index.ts`, Task 020) can re-export
// them under the `localStore` object.
// ---------------------------------------------------------------------------

#[wasm_bindgen(js_name = localStoreSaveEncryptedAgent)]
pub fn local_store_save_encrypted_agent(key: &str, material_json: &str) -> Result<(), JsError> {
    save_encrypted_agent(key, material_json).map_err(err_to_js)
}

#[wasm_bindgen(js_name = localStoreLoadEncryptedAgent)]
pub fn local_store_load_encrypted_agent(key: &str) -> Result<Option<String>, JsError> {
    load_encrypted_agent(key).map_err(err_to_js)
}

#[wasm_bindgen(js_name = localStoreSaveDocument)]
pub fn local_store_save_document(key: &str, signed_json: &str) -> Result<(), JsError> {
    save_document(key, signed_json).map_err(err_to_js)
}

#[wasm_bindgen(js_name = localStoreLoadDocument)]
pub fn local_store_load_document(key: &str) -> Result<Option<String>, JsError> {
    load_document(key).map_err(err_to_js)
}

#[wasm_bindgen(js_name = localStoreListKeys)]
pub fn local_store_list_keys(prefix: Option<String>) -> Result<Vec<String>, JsError> {
    list_keys(prefix.as_deref()).map_err(err_to_js)
}

#[wasm_bindgen(js_name = localStoreRemove)]
pub fn local_store_remove(key: &str) -> Result<(), JsError> {
    remove(key).map_err(err_to_js)
}

#[wasm_bindgen(js_name = localStoreClearAll)]
pub fn local_store_clear_all() -> Result<(), JsError> {
    clear_all().map_err(err_to_js)
}

// ---------------------------------------------------------------------------
// Tests — exercise the policy + namespacing on native targets. Browser
// behavior is exercised under `wasm-pack test --headless --chrome
// jacs-wasm --test local_store` (see `tests/local_store.rs`).
// ---------------------------------------------------------------------------

#[cfg(all(test, not(target_arch = "wasm32")))]
mod tests {
    use super::*;
    use std::sync::{Mutex, MutexGuard, OnceLock};

    // The native fallback uses a process-wide `BTreeMap`. Run every test
    // serially via this mutex so they don't see each other's keys.
    fn test_lock() -> MutexGuard<'static, ()> {
        static LOCK: OnceLock<Mutex<()>> = OnceLock::new();
        // If a previous test panicked while holding the lock the inner
        // mutex is poisoned; recover so the next test still runs.
        LOCK.get_or_init(|| Mutex::new(()))
            .lock()
            .unwrap_or_else(|p| p.into_inner())
    }

    /// Acquire the serial-test lock + reset the shared backing map.
    /// Returns the guard; callers must bind it for its full scope.
    fn enter() -> MutexGuard<'static, ()> {
        let g = test_lock();
        NativeStorage::shared().reset_for_tests();
        g
    }

    #[test]
    fn save_and_load_document_roundtrip() {
        let _guard = enter();
        save_document("k", r#"{"a":1}"#).expect("save");
        assert_eq!(
            load_document("k").expect("load"),
            Some(r#"{"a":1}"#.to_string())
        );
    }

    #[test]
    fn load_missing_key_returns_none() {
        let _guard = enter();
        assert_eq!(load_document("absent").expect("load"), None);
    }

    #[test]
    fn list_keys_with_prefix_filter() {
        let _guard = enter();
        save_document("alpha-1", r#"{"i":1}"#).unwrap();
        save_document("alpha-2", r#"{"i":2}"#).unwrap();
        save_document("beta-1", r#"{"i":3}"#).unwrap();
        let mut keys = list_keys(Some("alpha-")).expect("list");
        keys.sort();
        assert_eq!(keys, vec!["alpha-1".to_string(), "alpha-2".to_string()]);
    }

    #[test]
    fn list_keys_without_prefix_returns_all() {
        let _guard = enter();
        save_document("one", r#"{}"#).unwrap();
        save_document("two", r#"{}"#).unwrap();
        let mut keys = list_keys(None).expect("list");
        keys.sort();
        assert_eq!(keys, vec!["one".to_string(), "two".to_string()]);
    }

    #[test]
    fn remove_works_and_then_load_returns_none() {
        let _guard = enter();
        save_document("k", r#"{}"#).unwrap();
        remove("k").expect("remove");
        assert_eq!(load_document("k").expect("load"), None);
    }

    #[test]
    fn remove_missing_key_returns_key_not_found() {
        let _guard = enter();
        let err = remove("nope").expect_err("must error");
        assert_eq!(err.code(), "KeyNotFound");
    }

    #[test]
    fn clear_all_only_affects_jacs_prefix() {
        let _guard = enter();
        // Stash a non-jacs-prefixed key directly via the native shim to
        // simulate host-app state.
        NativeStorage::shared()
            .set_item("appstate", "preserved")
            .expect("seed");
        save_document("k", r#"{"a":1}"#).unwrap();
        clear_all().expect("clear");
        // The jacs-prefixed key is gone.
        assert_eq!(load_document("k").expect("load"), None);
        // The non-prefixed key survives.
        assert_eq!(
            NativeStorage::shared().get_item("appstate").expect("get"),
            Some("preserved".to_string())
        );
    }

    #[test]
    fn rejects_payload_with_pem_private_key_marker() {
        let _guard = enter();
        let payload = "-----BEGIN PRIVATE KEY-----\nbase64stuff\n-----END PRIVATE KEY-----";
        let err = save_document("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
        // And nothing was persisted.
        assert_eq!(load_document("k").expect("load"), None);
    }

    #[test]
    fn rejects_payload_with_top_level_password_field() {
        let _guard = enter();
        let payload = r#"{"password":"hunter2","other":1}"#;
        let err = save_encrypted_agent("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
        assert_eq!(load_encrypted_agent("k").expect("load"), None);
    }

    #[test]
    fn rejects_payload_with_uppercase_password_field() {
        let _guard = enter();
        // Case-insensitive on the key name.
        let payload = r#"{"Password":"hunter2"}"#;
        let err = save_document("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
    }

    #[test]
    fn secret_leak_walk_finds_no_plaintext_secret_after_typical_flow() {
        // Simulate the canonical flow: an encrypted material blob (no
        // plaintext password, no PEM private block) + a signed document
        // produced by the agent. Walk every key and assert nothing
        // leaked.
        let _guard = enter();
        let password = "verySecret-leak-walk-password!42";
        let private_key_bytes = vec![0x42u8; 32];
        let private_key_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode(&private_key_bytes)
        };
        // The encrypted blob wrapped in an AgentMaterial-shaped object —
        // matches the on-disk shape produced by jacs-core
        // `coreAgent.exportEncryptedMaterial(...)`. The V2 JSON envelope
        // is the value of `encrypted_private_key`.
        let envelope_bytes = jacs_core::envelope::encrypt_private_key(&private_key_bytes, password)
            .expect("encrypt V2 envelope");
        let envelope_obj: serde_json::Value =
            serde_json::from_slice(&envelope_bytes).expect("parse V2 envelope");
        let encrypted_material = serde_json::json!({
            "config": {"agent_id": "a"},
            "agent": {"jacsId": "a"},
            "public_key": [1, 2, 3],
            "encrypted_private_key": envelope_obj,
            "algorithm": "ed25519"
        })
        .to_string();
        save_encrypted_agent("agent-1", &encrypted_material).expect("save material");
        let signed_doc =
            r#"{"jacsId":"abc","jacsSignature":{"signature":"sig","signingAlgorithm":"ed25519"}}"#;
        save_document("doc-1", signed_doc).expect("save doc");

        // Walk every JS-facing key under the `jacs:` namespace and
        // assert no value contains the password literal, a PEM private
        // marker, the base64 form of the raw private key, or the literal
        // bytes printed via {:?}.
        let keys = list_keys(None).expect("list");
        for key in &keys {
            let value = load_document(key).expect("load");
            let raw = value.unwrap_or_default();
            assert!(
                !raw.contains(password),
                "key '{}' leaked password literal",
                key
            );
            assert!(
                !raw.contains(PEM_PRIVATE_KEY_MARKER),
                "key '{}' leaked PEM private key marker",
                key
            );
            assert!(
                !raw.contains(&private_key_b64),
                "key '{}' leaked base64 raw private key",
                key
            );
            // Also assert no debug-print form of the raw bytes leaked.
            let private_key_debug = format!("{:?}", private_key_bytes);
            assert!(
                !raw.contains(&private_key_debug),
                "key '{}' leaked debug-print form of raw private key",
                key
            );
        }
        // Also walk the raw underlying storage (in case some entry was
        // written outside the `jacs:` namespace — none should be).
        let len = NativeStorage::shared().length().unwrap();
        for i in 0..len {
            if let Some(raw_key) = NativeStorage::shared().key(i).unwrap()
                && let Some(value) = NativeStorage::shared().get_item(&raw_key).unwrap()
            {
                assert!(
                    !value.contains(password),
                    "leaked password under '{}'",
                    raw_key
                );
                assert!(
                    !value.contains(PEM_PRIVATE_KEY_MARKER),
                    "leaked PEM marker under '{}'",
                    raw_key
                );
                assert!(
                    !value.contains(&private_key_b64),
                    "leaked base64 raw key under '{}'",
                    raw_key
                );
            }
        }
    }

    #[test]
    fn validate_no_plaintext_secrets_accepts_valid_encrypted_envelope() {
        // The V2 envelope shape should always pass — its content is
        // ciphertext, salt, nonce, no plaintext password.
        let v2 = r#"{"jacsEncryptedPrivateKeyVersion":2,"cipher":"AES-256-GCM","ciphertext":"abc","salt":"def","nonce":"ghi"}"#;
        assert!(validate_no_plaintext_secrets(v2).is_ok());
    }

    #[test]
    fn validate_no_plaintext_secrets_accepts_non_json_payload() {
        // Arbitrary bytes / non-JSON: the JSON sniff is best-effort,
        // non-JSON falls through and is allowed (only the PEM marker
        // check applies).
        let raw = "not json at all";
        assert!(validate_no_plaintext_secrets(raw).is_ok());
    }

    // ---------------------------------------------------------------
    // Issue 004 / Task 029 — new negative tests for the strengthened
    // tripwire: nested credential keys + envelope-shape enforcement on
    // `save_encrypted_agent`. Each documents one banned shape.
    // ---------------------------------------------------------------

    #[test]
    fn rejects_payload_with_nested_password_field() {
        let _guard = enter();
        let payload = r#"{"outer":{"inner":{"password":"hunter2"}}}"#;
        let err = save_document("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
        assert!(
            format!("{err}").contains("/outer/inner/password"),
            "error should report the JSON pointer of the offending key, got: {err}"
        );
    }

    #[test]
    fn rejects_payload_with_passphrase_field() {
        let _guard = enter();
        // Synonym of `password`; PRD §3.1 calls it out as a credential.
        let payload = r#"{"settings":{"Passphrase":"hunter2"}}"#;
        let err = save_document("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
    }

    #[test]
    fn rejects_payload_with_secret_field_in_array() {
        let _guard = enter();
        // Inside an array of objects; the walk descends arrays too.
        let payload = r#"{"items":[{"id":1},{"secret":"shh"}]}"#;
        let err = save_document("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
        assert!(
            format!("{err}").contains("/items/1/secret"),
            "error should report array-aware JSON pointer, got: {err}"
        );
    }

    #[test]
    fn save_encrypted_agent_rejects_raw_private_key_in_envelope_field() {
        // Caller has accidentally serialised an AgentMaterial whose
        // `encrypted_private_key` value is a base64-encoded raw 32-byte
        // key (44 base64 chars) instead of a real envelope.
        let _guard = enter();
        let raw_b64 = {
            use base64::Engine;
            base64::engine::general_purpose::STANDARD.encode([0x42u8; 32])
        };
        let payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{raw_b64}","algorithm":"ed25519"}}"#
        );
        let err = save_encrypted_agent("k", &payload).expect_err("must refuse raw key");
        assert_eq!(err.code(), "RefusedPayload");
        assert!(
            format!("{err}").contains("too short"),
            "error should explain why the envelope is rejected, got: {err}"
        );
        // Nothing was persisted.
        assert_eq!(load_encrypted_agent("k").expect("load"), None);
    }

    #[test]
    fn save_encrypted_agent_rejects_arbitrary_non_envelope_string() {
        let _guard = enter();
        let payload = r#"{"config":{},"agent":{},"public_key":[1,2,3],"encrypted_private_key":"hello world this is not a key","algorithm":"ed25519"}"#;
        let err = save_encrypted_agent("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
    }

    #[test]
    fn save_encrypted_agent_rejects_missing_envelope_field() {
        let _guard = enter();
        let payload = r#"{"config":{},"agent":{},"public_key":[1,2,3],"algorithm":"ed25519"}"#;
        let err = save_encrypted_agent("k", payload).expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
        assert!(
            format!("{err}").contains("missing 'encrypted_private_key'"),
            "error should explain missing field, got: {err}"
        );
    }

    #[test]
    fn save_encrypted_agent_accepts_v2_envelope_shape() {
        // The canonical happy path: AgentMaterial with a real core-validated V2
        // encrypted envelope object as `encrypted_private_key`.
        let _guard = enter();
        let envelope_bytes =
            jacs_core::envelope::encrypt_private_key(&[0x33u8; 32], "unit-test-pw")
                .expect("encrypt V2 envelope");
        let envelope_obj: serde_json::Value =
            serde_json::from_slice(&envelope_bytes).expect("parse V2 envelope");
        let payload = serde_json::json!({
            "config": {},
            "agent": {},
            "public_key": [1, 2, 3],
            "encrypted_private_key": envelope_obj,
            "algorithm": "ed25519"
        })
        .to_string();
        save_encrypted_agent("k", &payload).expect("happy path V2 envelope");
        assert!(load_encrypted_agent("k").expect("load").is_some());
    }

    #[test]
    fn save_encrypted_agent_rejects_unauthenticated_raw_binary_and_kdf_less_v2_objects() {
        let _guard = enter();
        use base64::Engine as _;

        // 1. Raw 128-byte SLH-DSA-256s private key encoded as base64 must be refused.
        let raw_slh_256s = vec![0x77u8; 128];
        let b64 = base64::engine::general_purpose::STANDARD.encode(&raw_slh_256s);
        let payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{b64}","algorithm":"slh-dsa-sha2-256s"}}"#
        );
        assert_eq!(
            save_encrypted_agent("k-slh", &payload).unwrap_err().code(),
            "RefusedPayload"
        );

        // 2. V2-looking JSON object omitting `kdf` must fail strict core validation.
        let kdf_less = r#"{
            "config": {},
            "agent": {},
            "public_key": [1,2,3],
            "encrypted_private_key": {
                "jacsEncryptedPrivateKeyVersion": 2,
                "cipher": "AES-256-GCM",
                "ciphertext": "deadbeef",
                "salt": "saltsalt",
                "nonce": "noncenonce"
            },
            "algorithm": "ed25519"
        }"#;
        assert_eq!(
            save_encrypted_agent("k-nokdf", kdf_less)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );
    }

    #[test]
    fn save_encrypted_agent_rejects_non_json_payload() {
        let _guard = enter();
        let err = save_encrypted_agent("k", "not json").expect_err("must refuse");
        assert_eq!(err.code(), "RefusedPayload");
    }

    #[test]
    fn plat_h5_rejects_raw_mldsa87_pkcs8_pem_recovery_bundle_and_duplicate_json() {
        let _guard = enter();
        use base64::Engine as _;

        // 1. Raw 4896-byte ML-DSA-87 private key (base64 & byte array).
        let raw_pq = vec![0x5Au8; 4896];
        let raw_pq_b64 = base64::engine::general_purpose::STANDARD.encode(&raw_pq);
        let pq_payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{raw_pq_b64}","algorithm":"pq2025"}}"#
        );
        assert_eq!(
            save_encrypted_agent("pq-b64", &pq_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );
        let pq_arr_payload = serde_json::json!({
            "config": {},
            "agent": {},
            "public_key": [1, 2, 3],
            "encrypted_private_key": raw_pq,
            "algorithm": "pq2025"
        })
        .to_string();
        assert_eq!(
            save_encrypted_agent("pq-arr", &pq_arr_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );

        // 2. PKCS#8 DER private key (83-byte Ed25519 PKCS#8 v2 / EC PKCS#8).
        let mut der_pkcs8 = vec![0x30, 0x51, 0x02, 0x01, 0x01];
        der_pkcs8.resize(83, 0x11);
        let der_b64 = base64::engine::general_purpose::STANDARD.encode(&der_pkcs8);
        let der_payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{der_b64}","algorithm":"ed25519"}}"#
        );
        assert_eq!(
            save_encrypted_agent("pkcs8", &der_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );

        // 3. EC/RSA/OpenSSH/DSA PEM private keys & recovery/transfer bundles.
        for kind in ["EC", "RSA", "OPENSSH", "DSA"] {
            let pem = format!(
                "-----BEGIN {kind} PRIVATE KEY-----\nabc\n-----END {kind} PRIVATE KEY-----"
            );
            assert_eq!(
                save_document("pem", &pem).unwrap_err().code(),
                "RefusedPayload"
            );
        }
        let recovery_bundle = r#"{"code":"ABCD-EFGH-1234-5678","materialJson":"{}"}"#;
        assert_eq!(
            save_document("rec", recovery_bundle).unwrap_err().code(),
            "RefusedPayload"
        );

        // 4. Raw 128-byte SLH-DSA-256s secret key & forged kdf-less V2 JSON
        //    must both be rejected by strict encrypted envelope validation.
        let raw_slh_256s_b64 = base64::engine::general_purpose::STANDARD.encode([0x5Au8; 128]);
        let slh_payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{raw_slh_256s_b64}","algorithm":"slh-dsa-sha2-256s"}}"#
        );
        assert_eq!(
            save_encrypted_agent("slh-raw", &slh_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );
        let forged_v2 = serde_json::json!({
            "version": 2,
            "cipher": "chacha20-poly1305",
            "nonce": "AAAAAAAAAAAAAAAA",
            "ciphertext": "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="
        })
        .to_string();
        let forged_v2_b64 = base64::engine::general_purpose::STANDARD.encode(forged_v2.as_bytes());
        let forged_v2_payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{forged_v2_b64}","algorithm":"pq2025"}}"#
        );
        assert_eq!(
            save_encrypted_agent("forged-v2", &forged_v2_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );

        // 5. Raw 96-byte RFC 10073 composite private key and 115-byte PKCS#8
        //    DER must both be rejected; only Argon2id+AES-256-GCM V2 ciphertext
        //    for a composite agent may be persisted.
        let raw_composite_sk_b64 = base64::engine::general_purpose::STANDARD.encode([0x42u8; 96]);
        let raw_composite_payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{raw_composite_sk_b64}","algorithm":"mldsa87-ecdsa-p384-sha512"}}"#
        );
        assert_eq!(
            save_encrypted_agent("composite-raw-sk", &raw_composite_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );
        let mut composite_pkcs8 =
            jacs_core::composite::COMPOSITE_MLDSA87_P384_PKCS8_PREFIX.to_vec();
        composite_pkcs8.extend_from_slice(&[0x33u8; 96]);
        let composite_pkcs8_b64 =
            base64::engine::general_purpose::STANDARD.encode(&composite_pkcs8);
        let composite_pkcs8_payload = format!(
            r#"{{"config":{{}},"agent":{{}},"public_key":[1,2,3],"encrypted_private_key":"{composite_pkcs8_b64}","algorithm":"mldsa87-ecdsa-p384-sha512"}}"#
        );
        assert_eq!(
            save_encrypted_agent("composite-pkcs8", &composite_pkcs8_payload)
                .unwrap_err()
                .code(),
            "RefusedPayload"
        );
        let composite_agent =
            jacs_core::CoreAgent::ephemeral(jacs_core::SigningAlgorithm::CompositeMldsa87P384)
                .unwrap();
        let composite_material = composite_agent
            .export_encrypted_material("composite-local-store-pass")
            .unwrap();
        let composite_material_json = serde_json::to_string(&composite_material).unwrap();
        save_encrypted_agent("composite-encrypted-ok", &composite_material_json)
            .expect("valid Argon2id+AES-256-GCM V2 encrypted composite material must be accepted");

        // Misplaced 96-byte RFC 10073 private key and 115-byte PKCS#8 DER inside
        // `public_key` must be refused across ALL encodings (byte array, standard
        // base64, base64url no-pad/padded, hex, line-wrapped base64, JSON object,
        // and unmatched raw secret sizes such as 48B P-384 scalar / 4896B PQ2025 sk)
        // even when `encrypted_private_key` holds valid V2 ciphertext.
        let leaked_signer = jacs_core::composite::CompositeMldsa87P384Signer::generate().unwrap();
        let leaked_sk = leaked_signer.export_private_bytes().unwrap();
        let leaked_pkcs8 = leaked_signer.export_pkcs8_der().unwrap();
        let to_hex =
            |bytes: &[u8]| -> String { bytes.iter().map(|b| format!("{b:02x}")).collect() };
        let bad_public_keys = vec![
            serde_json::json!(leaked_sk.as_slice()),
            serde_json::json!(leaked_pkcs8.as_slice()),
            serde_json::json!(
                base64::engine::general_purpose::STANDARD.encode(leaked_sk.as_slice())
            ),
            serde_json::json!(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(leaked_sk.as_slice())
            ),
            serde_json::json!(
                base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(leaked_pkcs8.as_slice())
            ),
            serde_json::json!(
                base64::engine::general_purpose::URL_SAFE.encode(leaked_pkcs8.as_slice())
            ),
            serde_json::json!(to_hex(leaked_sk.as_slice())),
            serde_json::json!(to_hex(leaked_pkcs8.as_slice())),
            serde_json::json!(format!(
                "{}\n{}",
                &base64::engine::general_purpose::STANDARD.encode(leaked_sk.as_slice())[..64],
                &base64::engine::general_purpose::STANDARD.encode(leaked_sk.as_slice())[64..]
            )),
            serde_json::json!({"kty": "EC", "d": "secret-scalar"}),
            serde_json::json!(vec![0x42u8; 48]),
            serde_json::json!(vec![0x42u8; 80]),
            serde_json::json!(vec![0x42u8; 96]),
            serde_json::json!(vec![0x42u8; 4896]),
        ];
        for (idx, bad_pk) in bad_public_keys.into_iter().enumerate() {
            let mut misplaced = serde_json::to_value(&composite_material).unwrap();
            misplaced["public_key"] = bad_pk;
            let key = format!("composite-misplaced-sk-{idx}");
            assert_eq!(
                save_encrypted_agent(&key, &misplaced.to_string())
                    .unwrap_err()
                    .code(),
                "RefusedPayload",
                "case {idx} must be refused"
            );
            assert_eq!(
                load_encrypted_agent(&key).expect("load check"),
                None,
                "case {idx} must not write anything to storage"
            );
        }

        // 6. Duplicate-key JSON carrying a password must not bypass strict walk.
        let dup = r#"{"a":1,"a":2,"password":"leaked"}"#;
        assert_eq!(
            save_document("dup", dup).unwrap_err().code(),
            "RefusedPayload"
        );
    }
}
