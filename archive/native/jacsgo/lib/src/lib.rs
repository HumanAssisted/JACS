// All functions in this CGo FFI crate are `extern "C"` and inherently work
// with raw pointers across the C ABI boundary.  Marking every one `unsafe fn`
// would break the Go callers; a crate-level allow is the appropriate fix.
#![allow(clippy::not_unsafe_ptr_arg_deref)]

use ::jacs as jacs_core;
use jacs_core::agent::document::DocumentTraits;
use jacs_core::agent::payloads::PayloadTraits;
use jacs_core::agent::{AGENT_REGISTRATION_SIGNATURE_FIELDNAME, AGENT_SIGNATURE_FIELDNAME, Agent};
use jacs_core::crypt::KeyManager;
use jacs_core::crypt::hash::hash_string as core_hash_string;
use lazy_static::lazy_static;
use libc::{c_char, c_int, size_t};
use serde_json::Value;
use std::ffi::{CStr, CString};
use std::ptr;
use std::slice;
use std::sync::Arc;
use std::sync::Mutex;

// Declare the module so it's recognized at the crate root
pub mod conversion_utils;
use conversion_utils::json_to_c_string;

/// Error code returned by an integer-returning FFI export when its body panics.
const FFI_PANIC_CODE: c_int = -100;

/// Run an FFI export body under a panic boundary.
///
/// A panic unwinding across an `extern "C"` boundary aborts the whole process
/// on Rust >= 1.81. Every export funnels its body through `ffi_guard` so that a
/// panic in jacs core (verify/parse of untrusted input, agreement v2, a2a,
/// storage bridge, etc.) is caught, recorded in the thread-local last-error
/// (retrievable from Go via `jacs_simple_last_error`), and converted to the
/// export's documented error sentinel instead of aborting the host.
fn ffi_guard<T>(sentinel: T, body: impl FnOnce() -> T) -> T {
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(body)) {
        Ok(value) => value,
        Err(payload) => {
            let msg = panic_message(&payload);
            set_last_simple_error(format!("panic in jacs FFI: {msg}"));
            sentinel
        }
    }
}

/// Extract a human-readable message from a caught panic payload.
fn panic_message(payload: &Box<dyn std::any::Any + Send>) -> String {
    if let Some(s) = payload.downcast_ref::<&str>() {
        (*s).to_string()
    } else if let Some(s) = payload.downcast_ref::<String>() {
        s.clone()
    } else {
        "unknown panic".to_string()
    }
}

// ============================================================================
// JacsAgent Handle API - Recommended for concurrent usage
// ============================================================================
// Each JacsAgent handle has independent state, allowing multiple agents to be
// used concurrently in the same process. This is the recommended API for new code.

/// Opaque handle to a JACS agent instance.
/// Each handle maintains independent state and can be used concurrently.
pub struct JacsAgentHandle {
    agent: Arc<Mutex<Agent>>,
}

/// Create a new JacsAgent handle.
/// Returns a pointer to the handle, or null on failure.
/// The handle must be freed with jacs_agent_free() when no longer needed.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_new() -> *mut JacsAgentHandle {
    ffi_guard(ptr::null_mut(), || {
        let handle = Box::new(JacsAgentHandle {
            agent: Arc::new(Mutex::new(jacs_core::get_empty_agent())),
        });
        Box::into_raw(handle)
    })
}

/// Free a JacsAgent handle.
/// After this call, the handle pointer is invalid and must not be used.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_free(handle: *mut JacsAgentHandle) {
    ffi_guard((), || {
        if !handle.is_null() {
            unsafe {
                let _ = Box::from_raw(handle);
            }
        }
    })
}

/// Load JACS configuration into an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_load(
    handle: *mut JacsAgentHandle,
    config_path: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() || config_path.is_null() {
            return -1;
        }

        let config_path_str = match unsafe { CStr::from_ptr(config_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let handle_ref = unsafe { &*handle };
        let mut agent_ref = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return -3,
        };

        match agent_ref.load_by_config(config_path_str.to_string()) {
            Ok(_) => 0,
            Err(_) => -4,
        }
    })
}

/// Sign a string using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_string(
    handle: *mut JacsAgentHandle,
    data: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || data.is_null() {
            return ptr::null_mut();
        }

        let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.sign_string(data_str) {
            Ok(signature) => match CString::new(signature) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a string signature using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_string(
    handle: *mut JacsAgentHandle,
    data: *const c_char,
    signature_base64: *const c_char,
    public_key: *const u8,
    public_key_len: size_t,
    public_key_enc_type: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null()
            || data.is_null()
            || signature_base64.is_null()
            || public_key.is_null()
            || public_key_enc_type.is_null()
        {
            return -1;
        }

        let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let signature_str = match unsafe { CStr::from_ptr(signature_base64) }.to_str() {
            Ok(s) => s,
            Err(_) => return -3,
        };

        let enc_type_str = match unsafe { CStr::from_ptr(public_key_enc_type) }.to_str() {
            Ok(s) => s,
            Err(_) => return -4,
        };

        let public_key_vec = unsafe { slice::from_raw_parts(public_key, public_key_len) }.to_vec();

        let handle_ref = unsafe { &*handle };
        let agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return -5,
        };

        match agent.verify_string(
            data_str,
            signature_str,
            public_key_vec,
            Some(enc_type_str.to_string()),
        ) {
            Ok(_) => 0,
            Err(_) => -6,
        }
    })
}

/// Sign a request payload using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_request(
    handle: *mut JacsAgentHandle,
    payload_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || payload_json.is_null() {
            return ptr::null_mut();
        }

        let payload_str = match unsafe { CStr::from_ptr(payload_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let payload_value: Value = match jacs_core::strict_json::parse_strict_json(payload_str) {
            Ok(val) => val,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.sign_payload(payload_value) {
            Ok(signed) => match CString::new(signed) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a response payload using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_response(
    handle: *mut JacsAgentHandle,
    document_string: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.verify_payload(doc_str.to_string(), None) {
            Ok(payload) => json_to_c_string(&payload),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Create an agreement using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_create_agreement(
    handle: *mut JacsAgentHandle,
    document_string: *const c_char,
    agentids_json: *const c_char,
    question: *const c_char,
    context: *const c_char,
    agreement_fieldname: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_string.is_null() || agentids_json.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let agentids_str = match unsafe { CStr::from_ptr(agentids_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let agentids: Vec<String> =
            match jacs_core::strict_json::deserialize_strict_json(agentids_str) {
                Ok(ids) => ids,
                Err(_) => return ptr::null_mut(),
            };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_core::shared::document_add_agreement(
            &mut agent,
            doc_str,
            agentids,
            None,
            None,
            c_string_to_option(question),
            c_string_to_option(context),
            None,
            None,
            false,
            c_string_to_option(agreement_fieldname),
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Sign an agreement using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_agreement(
    handle: *mut JacsAgentHandle,
    document_string: *const c_char,
    agreement_fieldname: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_core::shared::document_sign_agreement(
            &mut agent,
            doc_str,
            None,
            None,
            None,
            None,
            false,
            c_string_to_option(agreement_fieldname),
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Check an agreement using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_check_agreement(
    handle: *mut JacsAgentHandle,
    document_string: *const c_char,
    agreement_fieldname: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_core::shared::document_check_agreement(
            &mut agent,
            doc_str,
            None,
            c_string_to_option(agreement_fieldname),
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify an agent using a handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_agent(
    handle: *mut JacsAgentHandle,
    agentfile: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() {
            return -1;
        }

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return -2,
        };

        if !agentfile.is_null() {
            let file_str = match unsafe { CStr::from_ptr(agentfile) }.to_str() {
                Ok(s) => s,
                Err(_) => return -3,
            };

            let agent_result = jacs_core::load_agent(Some(file_str.to_string()));
            match agent_result {
                Ok(loaded_agent) => {
                    *agent = loaded_agent;
                }
                Err(_) => return -4,
            }
        }

        if agent.verify_self_signature().is_err() {
            return -5;
        }

        match agent.verify_self_hash() {
            Ok(_) => 0,
            Err(_) => -6,
        }
    })
}

/// Create a document using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_create_document(
    handle: *mut JacsAgentHandle,
    document_string: *const c_char,
    custom_schema: *const c_char,
    outputfilename: *const c_char,
    no_save: c_int,
    attachments: *const c_char,
    embed: c_int,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        let embed_opt = if embed > 0 {
            Some(true)
        } else if embed < 0 {
            Some(false)
        } else {
            None
        };

        match jacs_core::shared::document_create(
            &mut agent,
            doc_str,
            c_string_to_option(custom_schema),
            c_string_to_option(outputfilename),
            no_save != 0,
            c_string_to_option(attachments).as_deref(),
            embed_opt,
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a document using an agent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_document(
    handle: *mut JacsAgentHandle,
    document_string: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() || document_string.is_null() {
            return -1;
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return -3,
        };

        let value = match agent.validate_header(doc_str) {
            Ok(value) => value,
            Err(_) => return -4,
        };
        if agent.verify_hash(&value).is_err() {
            return -5;
        }
        match agent.verify_external_document_signature_value(&value) {
            Ok(_) => 0,
            Err(_) => -6,
        }
    })
}

/// Verify a document by its ID from storage using an agent handle.
/// The document_id should be in "uuid:version" format.
/// Returns 0 on success (valid), -1 to -6 for various errors.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_document_by_id(
    handle: *mut JacsAgentHandle,
    document_id: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() || document_id.is_null() {
            return -1;
        }

        let doc_id_str = match unsafe { CStr::from_ptr(document_id) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        // Validate format
        if !doc_id_str.contains(':') {
            return -3;
        }

        use jacs_core::storage::StorageDocumentTraits;

        let storage = match jacs_core::storage::MultiStorage::default_new() {
            Ok(s) => s,
            Err(_) => return -4,
        };

        let doc = match storage.get_document(doc_id_str) {
            Ok(d) => d,
            Err(_) => return -5,
        };

        let doc_str = match serde_json::to_string(&doc.value) {
            Ok(s) => s,
            Err(_) => return -6,
        };

        let handle_ref = unsafe { &*handle };
        let mut agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return -7,
        };

        let value = match agent.validate_header(&doc_str) {
            Ok(value) => value,
            Err(_) => return -8,
        };
        if agent.verify_hash(&value).is_err() {
            return -9;
        }
        match agent.verify_external_document_signature_value(&value) {
            Ok(_) => 0,
            Err(_) => -10,
        }
    })
}

/// Re-encrypt the agent's private key via the hardened binding-core path
/// (symlink-safe, atomic replace, owner-only 0o600).
/// Returns 0 on success, negative values on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_reencrypt_key(
    handle: *mut JacsAgentHandle,
    old_password: *const c_char,
    new_password: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() || old_password.is_null() || new_password.is_null() {
            return -1;
        }

        let old_pw = match unsafe { CStr::from_ptr(old_password) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let new_pw = match unsafe { CStr::from_ptr(new_password) }.to_str() {
            Ok(s) => s,
            Err(_) => return -3,
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.reencrypt_key(old_pw, new_pw) {
            Ok(_) => 0,
            Err(_) => -4,
        }
    })
}

/// Forget the agent's unlocked private key at once. Returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_forget_unlocked_key(handle: *mut JacsAgentHandle) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() {
            return -1;
        }
        let handle_ref = unsafe { &*handle };
        jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent))
            .forget_unlocked_key();
        0
    })
}

/// Switch keeping the agent's unlocked private key between signatures on (not
/// 0) or off (0). It is off by default. Returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_set_keep_key_unlocked(
    handle: *mut JacsAgentHandle,
    keep: c_int,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() {
            return -1;
        }
        let handle_ref = unsafe { &*handle };
        jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent))
            .set_keep_key_unlocked(keep != 0);
        0
    })
}

/// Get the agent's JSON representation as a string.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_get_json(handle: *mut JacsAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }

        let handle_ref = unsafe { &*handle };
        let agent = match handle_ref.agent.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.get_value() {
            Some(value) => match CString::new(value.to_string()) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            None => ptr::null_mut(),
        }
    })
}

/// Get the agent's public key as PEM text.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_get_public_key_pem(handle: *mut JacsAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.get_public_key_pem() {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Get the public key document to serve at /.well-known/jacs-pubkey.json as JSON.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_get_well_known_json(handle: *mut JacsAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        clear_last_simple_error();
        if handle.is_null() {
            return ptr::null_mut();
        }

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match jacs_binding_core::well_known_key_document_json(&wrapper) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(error) => {
                set_last_simple_binding_error(&error);
                ptr::null_mut()
            }
        }
    })
}

/// Get the setup instructions for publishing the agent's DNS record and key
/// document as JSON.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_get_setup_instructions(
    handle: *mut JacsAgentHandle,
    domain: *const c_char,
    ttl: u32,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        clear_last_simple_error();
        if handle.is_null() || domain.is_null() {
            return ptr::null_mut();
        }

        let domain_str = match unsafe { CStr::from_ptr(domain) }.to_str() {
            Ok(s) => s,
            Err(_) => {
                set_last_simple_error("domain must be valid UTF-8".to_string());
                return ptr::null_mut();
            }
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.get_setup_instructions(domain_str, ttl) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(error) => {
                set_last_simple_binding_error(&error);
                ptr::null_mut()
            }
        }
    })
}

// ============================================================================
// Attestation API (feature-gated)
// ============================================================================

/// Create a signed attestation document.
/// params_json is a JSON string with subject, claims, and optional evidence/derivation/policyContext.
/// Returns a JSON string of the signed attestation document, or null on error.
/// Must be freed with jacs_free_string().
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_create_attestation(
    handle: *mut JacsAgentHandle,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        #[cfg(feature = "attestation")]
        {
            if handle.is_null() || params_json.is_null() {
                return ptr::null_mut();
            }

            let params_str = match unsafe { CStr::from_ptr(params_json) }.to_str() {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };

            let handle_ref = unsafe { &*handle };
            let wrapper =
                jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

            match wrapper.create_attestation(params_str) {
                Ok(result) => match CString::new(result) {
                    Ok(c_string) => c_string.into_raw(),
                    Err(_) => ptr::null_mut(),
                },
                Err(_) => ptr::null_mut(),
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = (handle, params_json);
            ptr::null_mut()
        }
    })
}

/// Verify an attestation document.
/// document_key is the attestation JSON, which is checked as given, or the key of a stored
/// attestation in "jacsId:jacsVersion" format.
/// full: 0 for local (signature+hash), non-zero for full (evidence+chain).
/// Returns a JSON string of the verification result, or null on error.
/// Must be freed with jacs_free_string().
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_attestation(
    handle: *mut JacsAgentHandle,
    document_key: *const c_char,
    full: c_int,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        #[cfg(feature = "attestation")]
        {
            if handle.is_null() || document_key.is_null() {
                return ptr::null_mut();
            }

            let key_str = match unsafe { CStr::from_ptr(document_key) }.to_str() {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };

            let handle_ref = unsafe { &*handle };
            let wrapper =
                jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

            let result = if full != 0 {
                wrapper.verify_attestation_full(key_str)
            } else {
                wrapper.verify_attestation(key_str)
            };

            match result {
                Ok(json) => match CString::new(json) {
                    Ok(c_string) => c_string.into_raw(),
                    Err(_) => ptr::null_mut(),
                },
                Err(_) => ptr::null_mut(),
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = (handle, document_key, full);
            ptr::null_mut()
        }
    })
}

/// Lift an existing signed document into an attestation with additional claims.
/// signed_doc_json: the signed JACS document JSON string.
/// claims_json: JSON array of claim objects.
/// Returns a JSON string of the new attestation document, or null on error.
/// Must be freed with jacs_free_string().
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_lift_to_attestation(
    handle: *mut JacsAgentHandle,
    signed_doc_json: *const c_char,
    claims_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        #[cfg(feature = "attestation")]
        {
            if handle.is_null() || signed_doc_json.is_null() || claims_json.is_null() {
                return ptr::null_mut();
            }

            let doc_str = match unsafe { CStr::from_ptr(signed_doc_json) }.to_str() {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };

            let claims_str = match unsafe { CStr::from_ptr(claims_json) }.to_str() {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };

            let handle_ref = unsafe { &*handle };
            let wrapper =
                jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

            match wrapper.lift_to_attestation(doc_str, claims_str) {
                Ok(result) => match CString::new(result) {
                    Ok(c_string) => c_string.into_raw(),
                    Err(_) => ptr::null_mut(),
                },
                Err(_) => ptr::null_mut(),
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = (handle, signed_doc_json, claims_json);
            ptr::null_mut()
        }
    })
}

/// Export an attestation as a DSSE (Dead Simple Signing Envelope) for in-toto/SLSA compatibility.
/// attestation_json: the attestation document JSON string.
/// Returns a JSON string of the DSSE envelope, or null on error.
/// Must be freed with jacs_free_string().
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_export_attestation_dsse(
    handle: *mut JacsAgentHandle,
    attestation_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        #[cfg(feature = "attestation")]
        {
            if handle.is_null() || attestation_json.is_null() {
                return ptr::null_mut();
            }

            let att_str = match unsafe { CStr::from_ptr(attestation_json) }.to_str() {
                Ok(s) => s,
                Err(_) => return ptr::null_mut(),
            };

            let handle_ref = unsafe { &*handle };
            let wrapper =
                jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

            match wrapper.export_attestation_dsse(att_str) {
                Ok(result) => match CString::new(result) {
                    Ok(c_string) => c_string.into_raw(),
                    Err(_) => ptr::null_mut(),
                },
                Err(_) => ptr::null_mut(),
            }
        }
        #[cfg(not(feature = "attestation"))]
        {
            let _ = (handle, attestation_json);
            ptr::null_mut()
        }
    })
}

// ============================================================================
// A2A API - Agent-to-Agent protocol operations
// ============================================================================

/// Export an A2A Agent Card for the current agent.
/// Returns a JSON string of the Agent Card, or null on error.
/// Must be freed with jacs_free_string().
#[cfg(feature = "a2a")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_export_agent_card(handle: *mut JacsAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.export_agent_card() {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Sign (wrap) an A2A artifact with the agent's key.
/// `artifact_json` is the artifact payload, `artifact_type` is the type string.
/// Returns a JSON string of the JACS-wrapped artifact, or null on error.
/// Must be freed with jacs_free_string().
#[cfg(feature = "a2a")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_a2a_artifact(
    handle: *mut JacsAgentHandle,
    artifact_json: *const c_char,
    artifact_type: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || artifact_json.is_null() || artifact_type.is_null() {
            return ptr::null_mut();
        }

        let art_str = match unsafe { CStr::from_ptr(artifact_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let type_str = match unsafe { CStr::from_ptr(artifact_type) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        #[allow(deprecated)]
        match wrapper.wrap_a2a_artifact(art_str, type_str, None) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a JACS-wrapped A2A artifact (crypto-only, no trust policy).
/// Returns a JSON string of the verification result, or null on error.
/// Must be freed with jacs_free_string().
#[cfg(feature = "a2a")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_a2a_artifact(
    handle: *mut JacsAgentHandle,
    wrapped_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || wrapped_json.is_null() {
            return ptr::null_mut();
        }

        let wrapped_str = match unsafe { CStr::from_ptr(wrapped_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.verify_a2a_artifact(wrapped_str) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a JACS-wrapped A2A artifact with trust policy enforcement.
/// Combines crypto verification with trust assessment.
/// Returns a JSON string of the verification result with trust info, or null on error.
/// Must be freed with jacs_free_string().
#[cfg(feature = "a2a")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_a2a_artifact_with_policy(
    handle: *mut JacsAgentHandle,
    wrapped_json: *const c_char,
    agent_card_json: *const c_char,
    policy: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null()
            || wrapped_json.is_null()
            || agent_card_json.is_null()
            || policy.is_null()
        {
            return ptr::null_mut();
        }

        let wrapped_str = match unsafe { CStr::from_ptr(wrapped_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let card_str = match unsafe { CStr::from_ptr(agent_card_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let policy_str = match unsafe { CStr::from_ptr(policy) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.verify_a2a_artifact_with_policy(wrapped_str, card_str, policy_str) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Assess an A2A agent's trustworthiness against a trust policy.
/// Returns a JSON string of the trust assessment, or null on error.
/// Must be freed with jacs_free_string().
#[cfg(feature = "a2a")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_assess_a2a_agent(
    handle: *mut JacsAgentHandle,
    agent_card_json: *const c_char,
    policy: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || agent_card_json.is_null() || policy.is_null() {
            return ptr::null_mut();
        }

        let card_str = match unsafe { CStr::from_ptr(agent_card_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let policy_str = match unsafe { CStr::from_ptr(policy) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.assess_a2a_agent(card_str, policy_str) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

// ============================================================================
// Protocol API - build_auth_header, canonicalize_json, sign_response,
// unwrap_signed_event
// ============================================================================

/// Build an Authorization header value for the current agent.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_build_auth_header(handle: *mut JacsAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.build_auth_header() {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Build a request-bound v2 Authorization header for the current agent.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_build_request_auth_header(
    handle: *mut JacsAgentHandle,
    method: *const c_char,
    url: *const c_char,
    body: *const u8,
    body_len: usize,
    audience: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null()
            || method.is_null()
            || url.is_null()
            || audience.is_null()
            || (body.is_null() && body_len != 0)
        {
            return ptr::null_mut();
        }

        let method = match unsafe { CStr::from_ptr(method) }.to_str() {
            Ok(value) => value,
            Err(_) => return ptr::null_mut(),
        };
        let url = match unsafe { CStr::from_ptr(url) }.to_str() {
            Ok(value) => value,
            Err(_) => return ptr::null_mut(),
        };
        let audience = match unsafe { CStr::from_ptr(audience) }.to_str() {
            Ok(value) => value,
            Err(_) => return ptr::null_mut(),
        };
        let body = if body_len == 0 {
            &[][..]
        } else {
            unsafe { std::slice::from_raw_parts(body, body_len) }
        };
        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.build_request_auth_header(method, url, body, audience) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Canonicalize a JSON string using RFC 8785 (JCS).
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_canonicalize_json(
    handle: *mut JacsAgentHandle,
    json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || json.is_null() {
            return ptr::null_mut();
        }

        let json_str = match unsafe { CStr::from_ptr(json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.canonicalize_json(json_str) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Sign a response payload (wraps in a JACS document via the protocol layer).
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_response(
    handle: *mut JacsAgentHandle,
    payload_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || payload_json.is_null() {
            return ptr::null_mut();
        }

        let payload_str = match unsafe { CStr::from_ptr(payload_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.sign_response(payload_str) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Encode a document as URL-safe base64 (no padding) for verification.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_encode_verify_payload(
    handle: *mut JacsAgentHandle,
    document: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.encode_verify_payload(doc_str) {
            Ok(encoded) => match CString::new(encoded) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Decode a URL-safe base64 verification payload back to the original document.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_decode_verify_payload(
    handle: *mut JacsAgentHandle,
    encoded: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || encoded.is_null() {
            return ptr::null_mut();
        }

        let encoded_str = match unsafe { CStr::from_ptr(encoded) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.decode_verify_payload(encoded_str) {
            Ok(decoded) => match CString::new(decoded) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Inspect a document ID without verification. The result is attacker-
/// controlled until the document is separately verified and must not drive
/// authorization, key lookup, replay, or trust decisions.
/// Checks jacsDocumentId, document_id, id in priority order.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_extract_document_id(
    handle: *mut JacsAgentHandle,
    document: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.extract_document_id(doc_str) {
            Ok(id) => match CString::new(id) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Unwrap and verify a signed event using the agent and server keys.
/// `event_json` is the signed event JSON string.
/// `server_keys_json` is the server public keys JSON string.
/// Returns a C string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_unwrap_signed_event(
    handle: *mut JacsAgentHandle,
    event_json: *const c_char,
    server_keys_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || event_json.is_null() || server_keys_json.is_null() {
            return ptr::null_mut();
        }

        let event_str = match unsafe { CStr::from_ptr(event_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let keys_str = match unsafe { CStr::from_ptr(server_keys_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let handle_ref = unsafe { &*handle };
        let wrapper = jacs_binding_core::AgentWrapper::from_inner(Arc::clone(&handle_ref.agent));

        match wrapper.unwrap_signed_event(event_str, keys_str) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify signed-event cryptography and freshness without consuming replay
/// state or returning payload data. The returned JSON claim must be paired with
/// an application-owned atomic shared replay store before payload release.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_prepare_signed_event_replay(
    handle: *mut JacsAgentHandle,
    event_json: *const c_char,
    server_keys_json: *const c_char,
    max_age_seconds: u64,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || event_json.is_null() || server_keys_json.is_null() {
            return ptr::null_mut();
        }
        let event = match unsafe { CStr::from_ptr(event_json) }.to_str() {
            Ok(value) => value,
            Err(_) => return ptr::null_mut(),
        };
        let keys = match unsafe { CStr::from_ptr(server_keys_json) }.to_str() {
            Ok(value) => value,
            Err(_) => return ptr::null_mut(),
        };
        let _handle_ref = unsafe { &*handle };
        simple_string_result(jacs_binding_core::prepare_signed_event_replay_binding_json(
            event,
            keys,
            max_age_seconds,
        ))
    })
}

// ============================================================================
// Legacy Global Singleton API - Deprecated, use JacsAgent handle API instead
// ============================================================================
// The following functions use a global singleton for backwards compatibility.
// New code should use the jacs_agent_* functions above.

lazy_static! {
    /// @deprecated Use jacs_agent_new() instead.
    pub static ref JACS_AGENT: Arc<Mutex<Agent>> = {
        let agent: Arc<Mutex<Agent>> = Arc::new(Mutex::new(jacs_core::get_empty_agent()));
        return agent;
    };
}

/// Load JACS configuration from the specified path
#[unsafe(no_mangle)]
pub extern "C" fn jacs_load(config_path: *const c_char) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if config_path.is_null() {
            return -1;
        }

        let config_path_str = match unsafe { CStr::from_ptr(config_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let mut agent_ref = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return -3,
        };

        match agent_ref.load_by_config(config_path_str.to_string()) {
            Ok(_) => 0,
            Err(_) => -4,
        }
    })
}

/// Free a string allocated by Rust
#[unsafe(no_mangle)]
pub extern "C" fn jacs_free_string(s: *mut c_char) {
    ffi_guard((), || {
        if s.is_null() {
            return;
        }
        unsafe {
            // Reconstruct the CString to properly deallocate
            let _ = CString::from_raw(s);
        }
    })
}

/// Sign a string and return the signature
#[unsafe(no_mangle)]
pub extern "C" fn jacs_sign_string(data: *const c_char) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if data.is_null() {
            return ptr::null_mut();
        }

        let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.sign_string(data_str) {
            Ok(signature) => match CString::new(signature) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Hash a string using JACS hashing
#[unsafe(no_mangle)]
pub extern "C" fn jacs_hash_string(data: *const c_char) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if data.is_null() {
            return ptr::null_mut();
        }

        let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let hash = core_hash_string(data_str);

        match CString::new(hash) {
            Ok(c_string) => c_string.into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a string signature
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_string(
    data: *const c_char,
    signature_base64: *const c_char,
    public_key: *const u8,
    public_key_len: size_t,
    public_key_enc_type: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if data.is_null()
            || signature_base64.is_null()
            || public_key.is_null()
            || public_key_enc_type.is_null()
        {
            return -1;
        }

        let data_str = match unsafe { CStr::from_ptr(data) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let signature_str = match unsafe { CStr::from_ptr(signature_base64) }.to_str() {
            Ok(s) => s,
            Err(_) => return -3,
        };

        let enc_type_str = match unsafe { CStr::from_ptr(public_key_enc_type) }.to_str() {
            Ok(s) => s,
            Err(_) => return -4,
        };

        let public_key_vec = unsafe { slice::from_raw_parts(public_key, public_key_len) }.to_vec();

        let agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return -5,
        };

        match agent.verify_string(
            data_str,
            signature_str,
            public_key_vec,
            Some(enc_type_str.to_string()),
        ) {
            Ok(_) => 0,
            Err(_) => -6,
        }
    })
}

/// Sign an agent
#[unsafe(no_mangle)]
pub extern "C" fn jacs_sign_agent(
    agent_string: *const c_char,
    public_key: *const u8,
    public_key_len: size_t,
    public_key_enc_type: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if agent_string.is_null() || public_key.is_null() || public_key_enc_type.is_null() {
            return ptr::null_mut();
        }

        let agent_str = match unsafe { CStr::from_ptr(agent_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let enc_type_str = match unsafe { CStr::from_ptr(public_key_enc_type) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let public_key_vec = unsafe { slice::from_raw_parts(public_key, public_key_len) }.to_vec();

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        let mut external_agent: Value = match agent.validate_agent(agent_str) {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        // Proceed with signature verification
        if agent
            .signature_verification_procedure(
                &external_agent,
                None,
                AGENT_SIGNATURE_FIELDNAME,
                public_key_vec,
                Some(enc_type_str.to_string()),
                None,
                None,
            )
            .is_err()
        {
            return ptr::null_mut();
        }

        // If all previous steps pass, proceed with signing
        let registration_signature = match agent.signing_procedure(
            &external_agent,
            None,
            AGENT_REGISTRATION_SIGNATURE_FIELDNAME,
        ) {
            Ok(sig) => sig,
            Err(_) => return ptr::null_mut(),
        };

        external_agent[AGENT_REGISTRATION_SIGNATURE_FIELDNAME] = registration_signature;

        match CString::new(external_agent.to_string()) {
            Ok(c_string) => c_string.into_raw(),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Create a JACS configuration
#[unsafe(no_mangle)]
pub extern "C" fn jacs_create_config(
    jacs_use_security: *const c_char,
    jacs_data_directory: *const c_char,
    jacs_key_directory: *const c_char,
    jacs_agent_private_key_filename: *const c_char,
    jacs_agent_public_key_filename: *const c_char,
    jacs_agent_key_algorithm: *const c_char,
    jacs_private_key_password: *const c_char,
    jacs_agent_id_and_version: *const c_char,
    jacs_default_storage: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let config = jacs_core::config::Config::new(
            c_string_to_option(jacs_use_security),
            c_string_to_option(jacs_data_directory),
            c_string_to_option(jacs_key_directory),
            c_string_to_option(jacs_agent_private_key_filename),
            c_string_to_option(jacs_agent_public_key_filename),
            c_string_to_option(jacs_agent_key_algorithm),
            c_string_to_option(jacs_private_key_password),
            c_string_to_option(jacs_agent_id_and_version),
            c_string_to_option(jacs_default_storage),
        );

        match serde_json::to_string_pretty(&config) {
            Ok(serialized) => match CString::new(serialized) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Create a JACS agent programmatically.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_create_agent(
    name: *const c_char,
    password: *const c_char,
    algorithm: *const c_char,
    data_directory: *const c_char,
    key_directory: *const c_char,
    config_path: *const c_char,
    agent_type: *const c_char,
    description: *const c_char,
    domain: *const c_char,
    default_storage: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if name.is_null() || password.is_null() {
            return ptr::null_mut();
        }

        let name_str = match unsafe { CStr::from_ptr(name) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let password_str = match unsafe { CStr::from_ptr(password) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_binding_core::create_agent_programmatic(
            name_str,
            password_str,
            c_string_to_option(algorithm).as_deref(),
            c_string_to_option(data_directory).as_deref(),
            c_string_to_option(key_directory).as_deref(),
            c_string_to_option(config_path).as_deref(),
            c_string_to_option(agent_type).as_deref(),
            c_string_to_option(description).as_deref(),
            c_string_to_option(domain).as_deref(),
            c_string_to_option(default_storage).as_deref(),
        ) {
            Ok(serialized) => match CString::new(serialized) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify an agent
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_agent(agentfile: *const c_char) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return -1,
        };

        if !agentfile.is_null() {
            let file_str = match unsafe { CStr::from_ptr(agentfile) }.to_str() {
                Ok(s) => s,
                Err(_) => return -2,
            };

            // Load agent from file
            let agent_result = jacs_core::load_agent(Some(file_str.to_string()));
            match agent_result {
                Ok(loaded_agent) => {
                    *agent = loaded_agent;
                }
                Err(_) => return -3,
            }
        }

        if agent.verify_self_signature().is_err() {
            return -4;
        }

        match agent.verify_self_hash() {
            Ok(_) => 0,
            Err(_) => -5,
        }
    })
}

/// Update an agent
#[unsafe(no_mangle)]
pub extern "C" fn jacs_update_agent(new_agent_string: *const c_char) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if new_agent_string.is_null() {
            return ptr::null_mut();
        }

        let agent_str = match unsafe { CStr::from_ptr(new_agent_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.update_self(agent_str) {
            Ok(updated) => match CString::new(updated) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a document
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_document(document_string: *const c_char) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if document_string.is_null() {
            return -1;
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return -3,
        };

        let value = match agent.validate_header(doc_str) {
            Ok(value) => value,
            Err(_) => return -4,
        };
        if agent.verify_hash(&value).is_err() {
            return -5;
        }
        match agent.verify_external_document_signature_value(&value) {
            Ok(_) => 0,
            Err(_) => -6,
        }
    })
}

/// Verify a signed document without loading an agent (standalone).
/// Returns a JSON string `{"valid":bool,"signer_id":"..."}` that must be freed with jacs_free_string, or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_document_standalone(
    signed_document: *const c_char,
    key_resolution: *const c_char,
    data_directory: *const c_char,
    key_directory: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if signed_document.is_null() {
            return ptr::null_mut();
        }
        let doc_str = match unsafe { CStr::from_ptr(signed_document) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let kr = if key_resolution.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(key_resolution) }.to_str().ok()
        };
        let dd = if data_directory.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(data_directory) }.to_str().ok()
        };
        let kd = if key_directory.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(key_directory) }.to_str().ok()
        };
        match jacs_binding_core::verify_document_standalone(doc_str, kr, dd, kd) {
            Ok(r) => {
                let mut json = serde_json::json!({
                    "valid": r.valid, "signer_id": r.signer_id,
                    "identity_bound": r.identity_bound(), "policy_accepted": r.policy_accepted(),
                    "identity_binding_status": r.identity_binding_status
                });
                if r.valid {
                    json["unsigned_sections"] =
                        serde_json::json!(jacs_binding_core::unsigned_sections(doc_str));
                }
                match CString::new(json.to_string()) {
                    Ok(cs) => cs.into_raw(),
                    Err(_) => ptr::null_mut(),
                }
            }
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Update a document
#[unsafe(no_mangle)]
pub extern "C" fn jacs_update_document(
    document_key: *const c_char,
    new_document_string: *const c_char,
    attachments_json: *const c_char,
    embed: c_int,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_key.is_null() || new_document_string.is_null() {
            return ptr::null_mut();
        }

        let key_str = match unsafe { CStr::from_ptr(document_key) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let doc_str = match unsafe { CStr::from_ptr(new_document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let attachments = if !attachments_json.is_null() {
            match unsafe { CStr::from_ptr(attachments_json) }.to_str() {
                Ok(s) => jacs_core::strict_json::deserialize_strict_json::<Vec<String>>(s).ok(),
                Err(_) => None,
            }
        } else {
            None
        };

        let embed_opt = if embed != 0 { Some(true) } else { None };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.update_document(key_str, doc_str, attachments, embed_opt) {
            Ok(doc) => match CString::new(doc.to_string()) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Create a document
#[unsafe(no_mangle)]
pub extern "C" fn jacs_create_document(
    document_string: *const c_char,
    custom_schema: *const c_char,
    outputfilename: *const c_char,
    no_save: c_int,
    attachments: *const c_char,
    embed: c_int,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        let embed_opt = if embed > 0 {
            Some(true)
        } else if embed < 0 {
            Some(false)
        } else {
            None
        };

        match jacs_core::shared::document_create(
            &mut agent,
            doc_str,
            c_string_to_option(custom_schema),
            c_string_to_option(outputfilename),
            no_save != 0,
            c_string_to_option(attachments).as_deref(),
            embed_opt,
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Create an agreement
#[unsafe(no_mangle)]
pub extern "C" fn jacs_create_agreement(
    document_string: *const c_char,
    agentids_json: *const c_char,
    question: *const c_char,
    context: *const c_char,
    agreement_fieldname: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_string.is_null() || agentids_json.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let agentids_str = match unsafe { CStr::from_ptr(agentids_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let agentids: Vec<String> =
            match jacs_core::strict_json::deserialize_strict_json(agentids_str) {
                Ok(ids) => ids,
                Err(_) => return ptr::null_mut(),
            };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_core::shared::document_add_agreement(
            &mut agent,
            doc_str,
            agentids,
            None,
            None,
            c_string_to_option(question),
            c_string_to_option(context),
            None,
            None,
            false,
            c_string_to_option(agreement_fieldname),
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Sign an agreement
#[unsafe(no_mangle)]
pub extern "C" fn jacs_sign_agreement(
    document_string: *const c_char,
    agreement_fieldname: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_core::shared::document_sign_agreement(
            &mut agent,
            doc_str,
            None,
            None,
            None,
            None,
            false,
            c_string_to_option(agreement_fieldname),
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Check an agreement
#[unsafe(no_mangle)]
pub extern "C" fn jacs_check_agreement(
    document_string: *const c_char,
    agreement_fieldname: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match jacs_core::shared::document_check_agreement(
            &mut agent,
            doc_str,
            None,
            c_string_to_option(agreement_fieldname),
        ) {
            Ok(result) => match CString::new(result) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Sign a request (for MCP)
#[unsafe(no_mangle)]
pub extern "C" fn jacs_sign_request(payload_json: *const c_char) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if payload_json.is_null() {
            return ptr::null_mut();
        }

        let payload_str = match unsafe { CStr::from_ptr(payload_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let payload_value: Value = match jacs_core::strict_json::parse_strict_json(payload_str) {
            Ok(val) => val,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.sign_payload(payload_value) {
            Ok(signed) => match CString::new(signed) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a response (for MCP)
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_response(document_string: *const c_char) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_string.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.verify_payload(doc_str.to_string(), None) {
            Ok(payload) => json_to_c_string(&payload),
            Err(_) => ptr::null_mut(),
        }
    })
}

/// Verify a response with agent ID (for MCP)
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_response_with_agent_id(
    document_string: *const c_char,
    agent_id_out: *mut *mut c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if document_string.is_null() || agent_id_out.is_null() {
            return ptr::null_mut();
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return ptr::null_mut(),
        };

        match agent.verify_payload_with_agent_id(doc_str.to_string(), None) {
            Ok((payload, agent_id)) => {
                // Set the agent_id output parameter
                match CString::new(agent_id) {
                    Ok(c_string) => unsafe { *agent_id_out = c_string.into_raw() },
                    Err(_) => unsafe { *agent_id_out = ptr::null_mut() },
                }

                // Return the payload
                json_to_c_string(&payload)
            }
            Err(_) => {
                unsafe { *agent_id_out = ptr::null_mut() }
                ptr::null_mut()
            }
        }
    })
}

/// Verify a signature on a document
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_signature(
    document_string: *const c_char,
    signature_field: *const c_char,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if document_string.is_null() {
            return -1;
        }

        let doc_str = match unsafe { CStr::from_ptr(document_string) }.to_str() {
            Ok(s) => s,
            Err(_) => return -2,
        };

        let mut agent = match JACS_AGENT.lock() {
            Ok(agent) => agent,
            Err(_) => return -3,
        };

        let value = match agent.validate_header(doc_str) {
            Ok(value) => value,
            Err(_) => return -4,
        };
        let sig_field_opt = c_string_to_option(signature_field);

        match agent.verify_document_signature_value(
            &value,
            sig_field_opt.as_deref(),
            None,
            None,
            None,
        ) {
            Ok(_) => 0,
            Err(_) => -5,
        }
    })
}

/// Run a read-only security audit and health checks.
/// config_path and recent_n may be null for defaults.
/// Returns a JSON string that must be freed with jacs_free_string(), or null on error.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_audit(config_path: *const c_char, recent_n: c_int) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let config = if config_path.is_null() {
            None
        } else {
            match unsafe { CStr::from_ptr(config_path) }.to_str() {
                Ok(s) => Some(s),
                Err(_) => return ptr::null_mut(),
            }
        };

        let recent = if recent_n > 0 {
            Some(recent_n as u32)
        } else {
            None
        };

        match jacs_binding_core::audit(config, recent) {
            Ok(json_string) => match CString::new(json_string) {
                Ok(c_string) => c_string.into_raw(),
                Err(_) => ptr::null_mut(),
            },
            Err(_) => ptr::null_mut(),
        }
    })
}

// Helper function to convert C string pointer to Option<String>
fn c_string_to_option(c_str: *const c_char) -> Option<String> {
    if c_str.is_null() {
        None
    } else {
        unsafe { CStr::from_ptr(c_str) }
            .to_str()
            .ok()
            .map(|s| s.to_string())
    }
}

// ============================================================================
// SimpleAgentWrapper FFI — narrow contract API
// ============================================================================
// These functions wrap `SimpleAgentWrapper` from `jacs-binding-core`,
// providing the same FFI contract as Python (PyO3) and Node.js (NAPI).
// ============================================================================

use jacs_binding_core::SimpleAgentWrapper;

// Thread-local storage for the last error message from SimpleAgent FFI calls.
// Go callers retrieve this via jacs_simple_last_error() when a function returns null.
thread_local! {
    static LAST_SIMPLE_ERROR: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
}

/// Store an error message in thread-local storage.
fn set_last_simple_error(msg: String) {
    LAST_SIMPLE_ERROR.with(|cell| {
        *cell.borrow_mut() = Some(msg);
    });
}

fn set_last_simple_binding_error(error: &jacs_binding_core::BindingCoreError) {
    set_last_simple_error(error.portable_message());
}

/// Clear the last error message.
fn clear_last_simple_error() {
    LAST_SIMPLE_ERROR.with(|cell| {
        *cell.borrow_mut() = None;
    });
}

/// Get the last error message from a SimpleAgent FFI call.
/// Returns null if no error has occurred. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_last_error() -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        LAST_SIMPLE_ERROR.with(|cell| match cell.borrow().as_ref() {
            Some(msg) => CString::new(msg.as_str())
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            None => ptr::null_mut(),
        })
    })
}

/// Opaque handle to a SimpleAgentWrapper instance.
pub struct SimpleAgentHandle {
    wrapper: SimpleAgentWrapper,
}

/// Create a new SimpleAgent with persistent identity.
/// Returns a handle, or null on failure.
/// `info_json_out` receives the agent info JSON (caller must free with jacs_free_string).
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_create(
    name: *const c_char,
    purpose: *const c_char,
    key_algorithm: *const c_char,
    info_json_out: *mut *mut c_char,
) -> *mut SimpleAgentHandle {
    ffi_guard(ptr::null_mut(), || {
        if name.is_null() || info_json_out.is_null() {
            return ptr::null_mut();
        }

        let name_str = match unsafe { CStr::from_ptr(name) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        let purpose_opt = if purpose.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(purpose) }.to_str().ok()
        };

        let algo_opt = if key_algorithm.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(key_algorithm) }.to_str().ok()
        };

        clear_last_simple_error();
        match SimpleAgentWrapper::create(name_str, purpose_opt, algo_opt) {
            Ok((wrapper, info_json)) => {
                if let Ok(c_info) = CString::new(info_json) {
                    unsafe { *info_json_out = c_info.into_raw() };
                } else {
                    unsafe { *info_json_out = ptr::null_mut() };
                }
                Box::into_raw(Box::new(SimpleAgentHandle { wrapper }))
            }
            Err(e) => {
                set_last_simple_binding_error(&e);
                ptr::null_mut()
            }
        }
    })
}

/// Load an existing SimpleAgent from a config file.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_load(
    config_path: *const c_char,
    strict: c_int,
) -> *mut SimpleAgentHandle {
    ffi_guard(ptr::null_mut(), || {
        let config = if config_path.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(config_path) }.to_str().ok()
        };

        let strict_opt = if strict < 0 { None } else { Some(strict != 0) };

        clear_last_simple_error();
        match SimpleAgentWrapper::load(config, strict_opt) {
            Ok(wrapper) => Box::into_raw(Box::new(SimpleAgentHandle { wrapper })),
            Err(e) => {
                set_last_simple_binding_error(&e);
                ptr::null_mut()
            }
        }
    })
}

/// Create an ephemeral (in-memory) SimpleAgent.
/// `info_json_out` receives the agent info JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_ephemeral(
    algorithm: *const c_char,
    info_json_out: *mut *mut c_char,
) -> *mut SimpleAgentHandle {
    ffi_guard(ptr::null_mut(), || {
        if info_json_out.is_null() {
            return ptr::null_mut();
        }

        let algo_opt = if algorithm.is_null() {
            None
        } else {
            unsafe { CStr::from_ptr(algorithm) }.to_str().ok()
        };

        clear_last_simple_error();
        match SimpleAgentWrapper::ephemeral(algo_opt) {
            Ok((wrapper, info_json)) => {
                if let Ok(c_info) = CString::new(info_json) {
                    unsafe { *info_json_out = c_info.into_raw() };
                } else {
                    unsafe { *info_json_out = ptr::null_mut() };
                }
                Box::into_raw(Box::new(SimpleAgentHandle { wrapper }))
            }
            Err(e) => {
                set_last_simple_binding_error(&e);
                ptr::null_mut()
            }
        }
    })
}

/// Create a SimpleAgent with full programmatic control via JSON parameters.
/// `info_json_out` receives the agent info JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_create_with_params(
    params_json: *const c_char,
    info_json_out: *mut *mut c_char,
) -> *mut SimpleAgentHandle {
    ffi_guard(ptr::null_mut(), || {
        if params_json.is_null() || info_json_out.is_null() {
            return ptr::null_mut();
        }

        let params_str = match unsafe { CStr::from_ptr(params_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };

        clear_last_simple_error();
        match SimpleAgentWrapper::create_with_params(params_str) {
            Ok((wrapper, info_json)) => {
                if let Ok(c_info) = CString::new(info_json) {
                    unsafe { *info_json_out = c_info.into_raw() };
                } else {
                    unsafe { *info_json_out = ptr::null_mut() };
                }
                Box::into_raw(Box::new(SimpleAgentHandle { wrapper }))
            }
            Err(e) => {
                set_last_simple_binding_error(&e);
                ptr::null_mut()
            }
        }
    })
}

/// Free a SimpleAgent handle.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_free(handle: *mut SimpleAgentHandle) {
    ffi_guard((), || {
        if !handle.is_null() {
            unsafe {
                let _ = Box::from_raw(handle);
            }
        }
    })
}

/// Generates a handle-only `*const SimpleAgentHandle -> *mut c_char` FFI export
/// that calls a `BindingResult<String>`-returning wrapper method and funnels the
/// result through `simple_string_result` (null-guard, clear/set the thread-local
/// error, `CString::into_raw`). Collapses the otherwise byte-identical getter
/// bodies; `simple_string_result` itself calls `clear_last_simple_error()`.
macro_rules! ffi_simple_getter {
    ($name:ident, $method:ident, $doc:literal) => {
        #[doc = $doc]
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(handle: *const SimpleAgentHandle) -> *mut c_char {
            ffi_guard(ptr::null_mut(), || {
                if handle.is_null() {
                    return ptr::null_mut();
                }
                let h = unsafe { &*handle };
                simple_string_result(h.wrapper.$method())
            })
        }
    };
}

ffi_simple_getter!(
    jacs_simple_get_agent_id,
    get_agent_id,
    "Get the agent ID. Caller must free result with jacs_free_string."
);

ffi_simple_getter!(
    jacs_simple_key_id,
    key_id,
    "Get the JACS key ID. Caller must free result with jacs_free_string."
);

/// Whether the agent is in strict mode.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_is_strict(handle: *const SimpleAgentHandle) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() {
            return 0;
        }
        let h = unsafe { &*handle };
        if h.wrapper.is_strict() { 1 } else { 0 }
    })
}

ffi_simple_getter!(
    jacs_simple_export_agent,
    export_agent,
    "Export the agent identity JSON. Caller must free result with jacs_free_string."
);

ffi_simple_getter!(
    jacs_simple_get_public_key_pem,
    get_public_key_pem,
    "Get the public key PEM. Caller must free result with jacs_free_string."
);

ffi_simple_getter!(
    jacs_simple_get_public_key_base64,
    get_public_key_base64,
    "Get the public key as base64. Caller must free result with jacs_free_string."
);

/// Diagnostics JSON. Caller must free result with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_diagnostics(handle: *const SimpleAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let diag = h.wrapper.diagnostics();
        CString::new(diag)
            .map(|c| c.into_raw())
            .unwrap_or(ptr::null_mut())
    })
}

/// Forget the agent's unlocked private key at once. Returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_forget_unlocked_key(handle: *const SimpleAgentHandle) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() {
            return -1;
        }
        unsafe { &*handle }.wrapper.forget_unlocked_key();
        0
    })
}

/// Switch keeping the agent's unlocked private key between signatures on (not
/// 0) or off (0). It is off by default. Returns 0 on success.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_set_keep_key_unlocked(
    handle: *const SimpleAgentHandle,
    keep: c_int,
) -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        if handle.is_null() {
            return -1;
        }
        unsafe { &*handle }.wrapper.set_keep_key_unlocked(keep != 0);
        0
    })
}

/// Config file path, if loaded from disk. Caller must free with jacs_free_string.
/// Returns null if the agent has no config path (e.g., ephemeral).
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_config_path(handle: *const SimpleAgentHandle) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        match h.wrapper.config_path() {
            Some(path) => CString::new(path)
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            None => ptr::null_mut(),
        }
    })
}

fn simple_string_result(result: jacs_binding_core::BindingResult<String>) -> *mut c_char {
    clear_last_simple_error();
    match result {
        Ok(value) => CString::new(value)
            .map(|c| c.into_raw())
            .unwrap_or(ptr::null_mut()),
        Err(e) => {
            set_last_simple_binding_error(&e);
            ptr::null_mut()
        }
    }
}

/// Export this agent's W3C did:wba identifier. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_w3c_did(
    handle: *const SimpleAgentHandle,
    origin: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let origin = c_string_to_option(origin);
        simple_string_result(h.wrapper.export_w3c_did(origin.as_deref()))
    })
}

/// Export this agent's W3C DID document JSON. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_w3c_did_document(
    handle: *const SimpleAgentHandle,
    origin: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let origin = c_string_to_option(origin);
        simple_string_result(h.wrapper.export_w3c_did_document_json(origin.as_deref()))
    })
}

/// Export this agent's W3C agent description JSON. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_w3c_agent_description(
    handle: *const SimpleAgentHandle,
    origin: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let origin = c_string_to_option(origin);
        simple_string_result(
            h.wrapper
                .export_w3c_agent_description_json(origin.as_deref()),
        )
    })
}

/// Generate W3C well-known discovery documents as JSON keyed by path.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_generate_w3c_well_known(
    handle: *const SimpleAgentHandle,
    origin: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let origin = c_string_to_option(origin);
        simple_string_result(h.wrapper.generate_w3c_well_known_json(origin.as_deref()))
    })
}

/// Sign a W3C request-bound DID authentication proof from params JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_sign_w3c_request(
    handle: *const SimpleAgentHandle,
    params_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || params_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let params = match c_string_to_option(params_json) {
            Some(value) => value,
            None => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.sign_w3c_request_json(&params))
    })
}

/// Verify a W3C request-bound DID authentication proof.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_verify_w3c_request(
    handle: *const SimpleAgentHandle,
    proof_json: *const c_char,
    did_document_json: *const c_char,
    body: *const c_char,
    max_age_seconds: u64,
    expected_method: *const c_char,
    expected_url: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || proof_json.is_null() || did_document_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let proof = match c_string_to_option(proof_json) {
            Some(value) => value,
            None => return ptr::null_mut(),
        };
        let did_document = match c_string_to_option(did_document_json) {
            Some(value) => value,
            None => return ptr::null_mut(),
        };
        let body = c_string_to_option(body);
        let expected_method = c_string_to_option(expected_method);
        let expected_url = c_string_to_option(expected_url);
        simple_string_result(h.wrapper.verify_w3c_request_json(
            &proof,
            &did_document,
            body.as_deref(),
            max_age_seconds,
            expected_method.as_deref(),
            expected_url.as_deref(),
        ))
    })
}

ffi_simple_getter!(
    jacs_simple_verify_self,
    verify_self,
    "Verify self. Returns VerificationResult JSON. Caller must free with jacs_free_string."
);

/// Verify a signed document. Returns VerificationResult JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_verify_json(
    handle: *const SimpleAgentHandle,
    signed_document: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || signed_document.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let doc_str = match unsafe { CStr::from_ptr(signed_document) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.verify_json(doc_str))
    })
}

/// Verify a document by ID. Returns VerificationResult JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_verify_by_id(
    handle: *const SimpleAgentHandle,
    document_id: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_id.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let id_str = match unsafe { CStr::from_ptr(document_id) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.verify_by_id_json(id_str))
    })
}

/// Verify a signed document with an explicit public key (base64-encoded).
/// Returns VerificationResult JSON. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_verify_with_key(
    handle: *const SimpleAgentHandle,
    signed_document: *const c_char,
    public_key_base64: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || signed_document.is_null() || public_key_base64.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let doc_str = match unsafe { CStr::from_ptr(signed_document) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let key_str = match unsafe { CStr::from_ptr(public_key_base64) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.verify_with_key_json(doc_str, key_str))
    })
}

/// Verify retained public human approval and document provenance without an agent.
/// Expected context and both role-specific pins must be independently supplied.
/// Returns complete report JSON; caller must free it with jacs_free_string.
#[cfg(feature = "human-approval")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_human_approved_document(
    bundle_json: *const c_char,
    expected_json: *const c_char,
    authority_json: *const c_char,
    provenance_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        let mut inputs = [""; 4];
        for (output, input) in
            inputs
                .iter_mut()
                .zip([bundle_json, expected_json, authority_json, provenance_json])
        {
            if input.is_null() {
                return simple_string_result(Err(jacs_binding_core::BindingCoreError::new(
                    jacs_binding_core::ErrorKind::InvalidArgument,
                    "human approval requires four non-null JSON arguments",
                )));
            }
            *output = match unsafe { CStr::from_ptr(input) }.to_str() {
                Ok(value) => value,
                Err(_) => {
                    return simple_string_result(Err(jacs_binding_core::BindingCoreError::new(
                        jacs_binding_core::ErrorKind::InvalidArgument,
                        "human approval arguments must be UTF-8 JSON",
                    )));
                }
            };
        }
        simple_string_result(SimpleAgentWrapper::verify_human_approved_document_json(
            inputs[0], inputs[1], inputs[2], inputs[3],
        ))
    })
}

/// Retain the handle-free ABI when native human-approval support is disabled.
#[cfg(not(feature = "human-approval"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_verify_human_approved_document(
    _bundle_json: *const c_char,
    _expected_json: *const c_char,
    _authority_json: *const c_char,
    _provenance_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        set_last_simple_error("human approval support not compiled".into());
        ptr::null_mut()
    })
}

/// Sign a JSON message. Returns signed document JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_sign_message(
    handle: *const SimpleAgentHandle,
    data_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || data_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let data_str = match unsafe { CStr::from_ptr(data_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.sign_message_json(data_str))
    })
}

/// Sign raw bytes. Returns base64 signature.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_sign_raw_bytes(
    handle: *const SimpleAgentHandle,
    data: *const u8,
    data_len: size_t,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || data.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let data_slice = unsafe { slice::from_raw_parts(data, data_len) };
        simple_string_result(h.wrapper.sign_raw_bytes_base64(data_slice))
    })
}

/// Sign a file. Returns signed document JSON.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_sign_file(
    handle: *const SimpleAgentHandle,
    file_path: *const c_char,
    embed: c_int,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || file_path.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.sign_file_json(path_str, embed != 0))
    })
}

/// Build the legacy unbound JACS Authorization header.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_build_legacy_auth_header(
    handle: *const SimpleAgentHandle,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        simple_string_result(h.wrapper.build_auth_header())
    })
}

/// Build a request-bound JACS v2 Authorization header.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_build_auth_header(
    handle: *const SimpleAgentHandle,
    method: *const c_char,
    url: *const c_char,
    body: *const u8,
    body_len: size_t,
    audience: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || method.is_null() || url.is_null() || audience.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let Some(method) = c_string_to_option(method) else {
            return ptr::null_mut();
        };
        let Some(url) = c_string_to_option(url) else {
            return ptr::null_mut();
        };
        let Some(audience) = c_string_to_option(audience) else {
            return ptr::null_mut();
        };
        let body = if body_len == 0 {
            &[][..]
        } else {
            if body.is_null() {
                return ptr::null_mut();
            }
            unsafe { slice::from_raw_parts(body, body_len) }
        };
        simple_string_result(
            h.wrapper
                .build_request_auth_header(&method, &url, body, &audience),
        )
    })
}

macro_rules! ffi_simple_string_arg {
    ($name:ident, $method:ident) => {
        #[unsafe(no_mangle)]
        pub extern "C" fn $name(
            handle: *const SimpleAgentHandle,
            input: *const c_char,
        ) -> *mut c_char {
            ffi_guard(ptr::null_mut(), || {
                if handle.is_null() || input.is_null() {
                    return ptr::null_mut();
                }
                let h = unsafe { &*handle };
                let Some(input) = c_string_to_option(input) else {
                    return ptr::null_mut();
                };
                simple_string_result(h.wrapper.$method(&input))
            })
        }
    };
}

ffi_simple_string_arg!(jacs_simple_canonicalize_json, canonicalize_json);
ffi_simple_string_arg!(jacs_simple_sign_response, sign_response);
ffi_simple_string_arg!(jacs_simple_decode_verify_payload, decode_verify_payload);
ffi_simple_string_arg!(jacs_simple_extract_document_id, extract_document_id);

/// Encode a verification payload. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_encode_verify_payload(
    handle: *const SimpleAgentHandle,
    input: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || input.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let Some(input) = c_string_to_option(input) else {
            return ptr::null_mut();
        };
        CString::new(h.wrapper.encode_verify_payload(&input))
            .map(CString::into_raw)
            .unwrap_or(ptr::null_mut())
    })
}

/// Strictly verify and unwrap a signed event.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_unwrap_signed_event(
    handle: *const SimpleAgentHandle,
    event_json: *const c_char,
    server_keys_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || event_json.is_null() || server_keys_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let Some(event) = c_string_to_option(event_json) else {
            return ptr::null_mut();
        };
        let Some(keys) = c_string_to_option(server_keys_json) else {
            return ptr::null_mut();
        };
        simple_string_result(h.wrapper.unwrap_signed_event(&event, &keys))
    })
}

/// Verify signed-event cryptography and freshness without consuming replay
/// state or returning payload data.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_prepare_signed_event_replay(
    handle: *const SimpleAgentHandle,
    event_json: *const c_char,
    server_keys_json: *const c_char,
    max_age_seconds: u64,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || event_json.is_null() || server_keys_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let Some(event) = c_string_to_option(event_json) else {
            return ptr::null_mut();
        };
        let Some(keys) = c_string_to_option(server_keys_json) else {
            return ptr::null_mut();
        };
        simple_string_result(h.wrapper.prepare_signed_event_replay_json(
            &event,
            &keys,
            max_age_seconds,
        ))
    })
}

/// Create a standalone JACS agreement v2 document. Returns agreement JSON.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_create_agreement_v2(
    handle: *const SimpleAgentHandle,
    input_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || input_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let input = match unsafe { CStr::from_ptr(input_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.create_agreement_v2_json(input))
    })
}

/// Apply an agreement v2 mutation. Returns successor agreement JSON.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_apply_agreement_v2(
    handle: *const SimpleAgentHandle,
    document_json: *const c_char,
    mutation_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_json.is_null() || mutation_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let document = match unsafe { CStr::from_ptr(document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let mutation = match unsafe { CStr::from_ptr(mutation_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.apply_agreement_v2_json(document, mutation))
    })
}

/// Add this agent's signer, witness, or notary agreement signature.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_sign_agreement_v2(
    handle: *const SimpleAgentHandle,
    document_json: *const c_char,
    role: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_json.is_null() || role.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let document = match unsafe { CStr::from_ptr(document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let role = match unsafe { CStr::from_ptr(role) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.sign_agreement_v2_json(document, role))
    })
}

/// Verify agreement v2 invariants. Returns AgreementV2VerificationReport JSON.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_verify_agreement_v2(
    handle: *const SimpleAgentHandle,
    document_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || document_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let document = match unsafe { CStr::from_ptr(document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.verify_agreement_v2_json(document))
    })
}

/// Detect whether two successor versions are transcript-only mergeable.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_detect_agreement_v2_branch_conflict(
    handle: *const SimpleAgentHandle,
    base_document_json: *const c_char,
    left_document_json: *const c_char,
    right_document_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null()
            || base_document_json.is_null()
            || left_document_json.is_null()
            || right_document_json.is_null()
        {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let base = match unsafe { CStr::from_ptr(base_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let left = match unsafe { CStr::from_ptr(left_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let right = match unsafe { CStr::from_ptr(right_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(
            h.wrapper
                .detect_agreement_v2_branch_conflict_json(base, left, right),
        )
    })
}

/// Auto-merge two transcript-only branches. Returns successor agreement JSON.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_merge_agreement_v2_transcript_branches(
    handle: *const SimpleAgentHandle,
    base_document_json: *const c_char,
    left_document_json: *const c_char,
    right_document_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null()
            || base_document_json.is_null()
            || left_document_json.is_null()
            || right_document_json.is_null()
        {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let base = match unsafe { CStr::from_ptr(base_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let left = match unsafe { CStr::from_ptr(left_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let right = match unsafe { CStr::from_ptr(right_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(
            h.wrapper
                .merge_agreement_v2_transcript_branches_json(base, left, right),
        )
    })
}

/// Resolve a conflicting branch by applying an explicit resolution mutation.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_resolve_agreement_v2_branch_conflict(
    handle: *const SimpleAgentHandle,
    base_document_json: *const c_char,
    previous_document_json: *const c_char,
    side_branch_document_json: *const c_char,
    mutation_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null()
            || base_document_json.is_null()
            || previous_document_json.is_null()
            || side_branch_document_json.is_null()
            || mutation_json.is_null()
        {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let base = match unsafe { CStr::from_ptr(base_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let previous = match unsafe { CStr::from_ptr(previous_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let side_branch = match unsafe { CStr::from_ptr(side_branch_document_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let mutation = match unsafe { CStr::from_ptr(mutation_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.resolve_agreement_v2_branch_conflict_json(
            base,
            previous,
            side_branch,
            mutation,
        ))
    })
}

#[cfg(not(feature = "agreements"))]
fn agreement_v2_not_compiled() -> *mut c_char {
    set_last_simple_error("agreement v2 support not compiled".to_string());
    ptr::null_mut()
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_create_agreement_v2(
    _handle: *const SimpleAgentHandle,
    _input_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_apply_agreement_v2(
    _handle: *const SimpleAgentHandle,
    _document_json: *const c_char,
    _mutation_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_sign_agreement_v2(
    _handle: *const SimpleAgentHandle,
    _document_json: *const c_char,
    _role: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_verify_agreement_v2(
    _handle: *const SimpleAgentHandle,
    _document_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_detect_agreement_v2_branch_conflict(
    _handle: *const SimpleAgentHandle,
    _base_document_json: *const c_char,
    _left_document_json: *const c_char,
    _right_document_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_merge_agreement_v2_transcript_branches(
    _handle: *const SimpleAgentHandle,
    _base_document_json: *const c_char,
    _left_document_json: *const c_char,
    _right_document_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_resolve_agreement_v2_branch_conflict(
    _handle: *const SimpleAgentHandle,
    _base_document_json: *const c_char,
    _previous_document_json: *const c_char,
    _side_branch_document_json: *const c_char,
    _mutation_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

// ============================================================================
// Compatibility key + ecosystem export FFI (P2 Tasks 002–004c)
// ============================================================================
// These wrap the binding-core SimpleAgentWrapper ES256 compatibility methods.
// Identity exports (JWKS, key binding) auto-issue the default identity
// binding; content exports (AP2 mandate, Agreement-v2 VC) require the
// explicit `ap2-mandate` / `agreement-vc` scope granted via
// `jacs agent issue-compat-binding`. Errors are reported via
// `set_last_simple_error`.

ffi_simple_getter!(
    jacs_simple_add_compat_key,
    add_compat_key_json,
    "Add the ES256 ecosystem compatibility key to an EXISTING agent. Returns CompatKeyInfo JSON. Caller must free with jacs_free_string."
);

/// Issue (or re-issue) the native-root-signed compatibility key binding
/// (P2 Task 003, FR11/FR24 — deep-review Issue 003 parity surface).
/// `scopes_json` may be null or empty for the default identity scopes, or a
/// JSON array of scope strings — the content scopes `ap2-mandate` /
/// `agreement-vc` are only ever granted through this explicit call.
/// `expires_at` is an optional RFC 3339 timestamp (null or empty = no
/// expiry; invalid values are rejected at issuance). Returns the binding
/// document JSON. Caller must free with jacs_free_string.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_issue_compat_binding(
    handle: *const SimpleAgentHandle,
    scopes_json: *const c_char,
    expires_at: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        // Null scopes means "defaults" — the wrapper treats "" the same way.
        let scopes = c_string_to_option(scopes_json).unwrap_or_default();
        // Null OR empty expires_at means "no expiry".
        let expires = c_string_to_option(expires_at).filter(|s| !s.trim().is_empty());
        simple_string_result(
            h.wrapper
                .issue_compat_binding_json(&scopes, expires.as_deref()),
        )
    })
}

ffi_simple_getter!(
    jacs_simple_export_compatibility_jwks,
    export_compatibility_jwks_json,
    "Export the compatibility JWKS (ES256 public key only). Caller must free with jacs_free_string."
);

ffi_simple_getter!(
    jacs_simple_export_compatibility_key_binding,
    export_compatibility_key_binding_json,
    "Export the native-root-signed compatibility key binding document. Caller must free with jacs_free_string."
);

/// Export the AP2 merchant-authorization mandate for a UCP checkout as a
/// detached ES256 JWS. Requires the explicit `ap2-mandate` binding scope.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_ap2_mandate(
    handle: *const SimpleAgentHandle,
    checkout_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || checkout_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let checkout = match unsafe { CStr::from_ptr(checkout_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.export_ap2_mandate_json(checkout))
    })
}

/// Export the A2A agent card signed with the ES256 compatibility key.
#[cfg(feature = "a2a")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_a2a_agent_card(
    handle: *const SimpleAgentHandle,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        simple_string_result(h.wrapper.export_a2a_agent_card_json())
    })
}

#[cfg(not(feature = "a2a"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_a2a_agent_card(
    _handle: *const SimpleAgentHandle,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        set_last_simple_error("a2a support not compiled".to_string());
        ptr::null_mut()
    })
}

/// Export an Agreement-v2 JSON document as a Verifiable Credential with an
/// `ecdsa-jcs-2019` Data Integrity proof. Requires the explicit
/// `agreement-vc` binding scope.
#[cfg(feature = "agreements")]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_agreement_v2_as_vc(
    handle: *const SimpleAgentHandle,
    agreement_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || agreement_json.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let agreement = match unsafe { CStr::from_ptr(agreement_json) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        simple_string_result(h.wrapper.export_agreement_v2_as_vc_json(agreement))
    })
}

#[cfg(not(feature = "agreements"))]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_simple_export_agreement_v2_as_vc(
    _handle: *const SimpleAgentHandle,
    _agreement_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || agreement_v2_not_compiled())
}

// ============================================================================
// Inline text + media FFI exports (Task 12 — PRD §3.1, §3.2, §4.1, §4.2)
// ============================================================================
// The five new exports below match the binding-core SimpleAgentWrapper methods
// `sign_text_file_json`, `verify_text_file_json`, `sign_image_json`,
// `verify_image_json`, and `extract_media_signature_json`. Each takes an
// optional `opts_json` C string (may be null for defaults) and returns a JSON
// envelope on the heap (caller frees with `jacs_free_string`). Errors are
// reported via `set_last_simple_error`.
//
// **Error envelope contract (PRD §C1).**
// On failure the wrapper distinguishes typed errors (e.g., MissingSignature
// in strict mode) from generic failures by emitting a structured JSON
// envelope: `{"error":"<message>","error_kind":"<ErrorKind>"}`. The Go
// binding parses this envelope and, when `error_kind == "MissingSignature"`,
// returns the `ErrMissingSignature` sentinel so callers can match via
// `errors.Is(err, ErrMissingSignature)`.

/// Convert an `Option<&CStr>` reference into an owned `&str` defaulting to "".
fn opts_str(opts_json: *const c_char) -> &'static str {
    if opts_json.is_null() {
        ""
    } else {
        // SAFETY: caller guarantees opts_json is null-terminated UTF-8.
        unsafe { CStr::from_ptr(opts_json) }.to_str().unwrap_or("")
    }
}

/// Build the structured error envelope used by the inline-text / media exports.
/// PRD §C1: callers (Go binding) match on `error_kind == "MissingSignature"`
/// to surface the typed sentinel `ErrMissingSignature`.
fn simple_error_envelope(err: &jacs_binding_core::BindingCoreError) -> *mut c_char {
    let envelope = serde_json::json!({
        "error": err.message,
        "error_kind": format!("{:?}", err.kind),
    });
    let s = envelope.to_string();
    set_last_simple_error(s.clone());
    CString::new(s)
        .map(|c| c.into_raw())
        .unwrap_or(ptr::null_mut())
}

/// Sign a text/markdown file in place by appending an inline JACS signature
/// block. `opts_json` may be null or `"{}"` for defaults; otherwise it accepts
/// the same JSON shape as the binding-core wrapper (e.g., `{"backup": false}`).
/// Returns either the success outcome JSON or the structured error envelope.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_text(
    handle: *const SimpleAgentHandle,
    file_path: *const c_char,
    opts_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || file_path.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let opts = opts_str(opts_json);
        clear_last_simple_error();
        match h.wrapper.sign_text_file_json(path_str, opts) {
            Ok(json) => CString::new(json)
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            Err(e) => simple_error_envelope(&e),
        }
    })
}

/// Verify an inline JACS signature in a text/markdown file. `opts_json` may
/// carry `{"strict": true|false, "keyDir": "/path"}`. In strict mode missing
/// signatures return the structured error envelope with
/// `error_kind == "MissingSignature"`.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_text(
    handle: *const SimpleAgentHandle,
    file_path: *const c_char,
    opts_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || file_path.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let opts = opts_str(opts_json);
        clear_last_simple_error();
        match h.wrapper.verify_text_file_json(path_str, opts) {
            Ok(json) => CString::new(json)
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            Err(e) => simple_error_envelope(&e),
        }
    })
}

/// Sign a PNG / JPEG / WebP image, embedding a JACS signature.
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_sign_image(
    handle: *const SimpleAgentHandle,
    input_path: *const c_char,
    output_path: *const c_char,
    opts_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || input_path.is_null() || output_path.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let in_path = match unsafe { CStr::from_ptr(input_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let out_path = match unsafe { CStr::from_ptr(output_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let opts = opts_str(opts_json);
        clear_last_simple_error();
        match h.wrapper.sign_image_json(in_path, out_path, opts) {
            Ok(json) => CString::new(json)
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            Err(e) => simple_error_envelope(&e),
        }
    })
}

/// Verify a JACS signature embedded in an image. Strict missing-signature
/// returns the structured error envelope (see `jacs_agent_verify_text`).
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_verify_image(
    handle: *const SimpleAgentHandle,
    file_path: *const c_char,
    opts_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || file_path.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let opts = opts_str(opts_json);
        clear_last_simple_error();
        match h.wrapper.verify_image_json(path_str, opts) {
            Ok(json) => CString::new(json)
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            Err(e) => simple_error_envelope(&e),
        }
    })
}

/// Extract the JACS signature payload embedded in a signed image. `opts_json`
/// may carry `{"rawPayload": true}` to return the base64url wire form.
/// Always returns a JSON envelope (`{"present": bool, "payload": string|null}`).
#[unsafe(no_mangle)]
pub extern "C" fn jacs_agent_extract_media_signature(
    handle: *const SimpleAgentHandle,
    file_path: *const c_char,
    opts_json: *const c_char,
) -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        if handle.is_null() || file_path.is_null() {
            return ptr::null_mut();
        }
        let h = unsafe { &*handle };
        let path_str = match unsafe { CStr::from_ptr(file_path) }.to_str() {
            Ok(s) => s,
            Err(_) => return ptr::null_mut(),
        };
        let opts = opts_str(opts_json);
        clear_last_simple_error();
        match h.wrapper.extract_media_signature_json(path_str, opts) {
            Ok(json) => CString::new(json)
                .map(|c| c.into_raw())
                .unwrap_or(ptr::null_mut()),
            Err(e) => simple_error_envelope(&e),
        }
    })
}

#[cfg(test)]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_test_panic_cint() -> c_int {
    ffi_guard(FFI_PANIC_CODE, || {
        panic!("intentional test panic (cint)");
    })
}

#[cfg(test)]
#[unsafe(no_mangle)]
pub extern "C" fn jacs_test_panic_cchar() -> *mut c_char {
    ffi_guard(ptr::null_mut(), || {
        panic!("intentional test panic (cchar)");
    })
}

#[cfg(test)]
mod ffi_panic_tests {
    use super::*;
    use std::ffi::CStr;

    #[test]
    fn guard_converts_int_panic_to_sentinel_and_sets_last_error() {
        clear_last_simple_error();
        let rc = jacs_test_panic_cint();
        assert_eq!(
            rc, FFI_PANIC_CODE,
            "panic must map to FFI_PANIC_CODE, not abort"
        );
        let err = jacs_simple_last_error();
        assert!(!err.is_null(), "panic must record a last-error message");
        let msg = unsafe { CStr::from_ptr(err) }
            .to_string_lossy()
            .into_owned();
        jacs_free_string(err);
        assert!(
            msg.contains("panic"),
            "last-error should mention panic, got: {msg}"
        );
        assert!(msg.contains("intentional test panic"), "got: {msg}");
    }

    #[test]
    fn guard_converts_char_panic_to_null() {
        clear_last_simple_error();
        let p = jacs_test_panic_cchar();
        assert!(p.is_null(), "panic must map to null pointer, not abort");
        let err = jacs_simple_last_error();
        assert!(!err.is_null());
        jacs_free_string(err);
    }

    #[test]
    fn replay_preparation_exports_reject_null_handles_and_inputs() {
        assert!(
            jacs_agent_prepare_signed_event_replay(ptr::null_mut(), ptr::null(), ptr::null(), 300,)
                .is_null()
        );
        assert!(
            jacs_simple_prepare_signed_event_replay(ptr::null(), ptr::null(), ptr::null(), 300,)
                .is_null()
        );
    }

    #[cfg(feature = "human-approval")]
    #[test]
    fn human_approved_document_export_rejects_null_and_non_utf8_arguments() {
        let json = CString::new("{}").unwrap();
        let invalid_utf8 = [0xff_u8, 0];
        for invalid in [ptr::null(), invalid_utf8.as_ptr().cast()] {
            for index in 0..4 {
                let mut inputs = [json.as_ptr(); 4];
                inputs[index] = invalid;
                set_last_simple_error("stale error".into());
                let result =
                    jacs_verify_human_approved_document(inputs[0], inputs[1], inputs[2], inputs[3]);
                assert!(result.is_null());
                let error = jacs_simple_last_error();
                assert!(!error.is_null());
                let message = unsafe { CStr::from_ptr(error) }.to_string_lossy();
                assert!(message.contains("InvalidArgument"), "{message}");
                jacs_free_string(error);
            }
        }
    }

    #[cfg(not(feature = "human-approval"))]
    #[test]
    fn human_approved_document_export_reports_disabled_feature() {
        assert!(
            jacs_verify_human_approved_document(
                ptr::null(), ptr::null(), ptr::null(), ptr::null(),
            )
            .is_null()
        );
        let error = jacs_simple_last_error();
        assert!(!error.is_null());
        let message = unsafe { CStr::from_ptr(error) }.to_string_lossy();
        assert!(message.contains("human approval support not compiled"));
        jacs_free_string(error);
    }
}
