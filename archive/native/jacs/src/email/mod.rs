//! JACS email signing and verification module.
//!
//! Provides functions for signing emails with JACS detached signatures and
//! verifying those signatures. All cryptographic operations are handled by
//! types implementing [`JacsSigner`].
//!
//! ## Quick start
//!
//! ```ignore
//! use jacs::email::{sign_email, verify_email, verify_email_content, JacsSigner};
//! use jacs::simple::SimpleAgent;
//!
//! // Sign: pass any JacsSigner — SimpleAgent implements it out of the box
//! let signed_eml = sign_email(&raw_eml, &my_agent)?;
//!
//! // Verify: crypto + content hash comparison
//! let pubkey = sender_agent.get_public_key()?;
//! let result = verify_email(&signed_eml, &my_agent, &pubkey)?;
//! assert!(result.valid);
//! ```
//!
//! ## Key design points
//!
//! - [`JacsSigner`] trait decouples email functions from concrete agent types.
//!   `SimpleAgent` and any custom wrapper can implement it.
//! - Signing uses [`JacsSigner::sign_message()`] to create a real JACS document.
//!   No manual crypto in the email module.
//! - Verification uses [`JacsSigner::verify_with_key()`] for cryptographic
//!   verification against an arbitrary sender's public key.
//! - Forwarding is built-in: if the email already has a JACS signature attachment,
//!   [`sign_email`] renames it and links via `parent_signature_hash`.
//!
//! See the full guide: `docs/jacsbook/src/guides/email-signing.md`

use crate::error::JacsError;
use crate::simple::{SignedDocument, VerificationResult};

pub(crate) mod attachment;
pub(crate) mod canonicalize;
mod result;
mod sign;
mod strict_mime;
mod transport;
#[cfg(test)]
mod unsigned_parts_tests;
mod verify;

// Public error types (needed by callers to handle errors).
pub mod error;
pub use error::EmailError;

// Public type definitions (needed to inspect results and documents).
pub mod types;
pub use types::{
    AttachmentEntry, BodyPartEntry, ChainEntry, ContentVerificationResult, EmailSignatureHeaders,
    EmailSignaturePayload, FieldResult, FieldStatus, JacsEmailMetadata, JacsEmailSignature,
    JacsEmailSignatureDocument, ParsedAttachment, ParsedBodyPart, ParsedEmailParts,
    SignedHeaderEntry, UnsignedPart, VerifiedEmailDocument,
};

// Signing: the primary sender-side function.
pub use sign::{
    build_html_inline_email_signature_payload, canonicalize_json_rfc8785, sign_email,
    sign_email_html, sign_email_html_named, sign_email_named, sign_email_named_with_extras,
    sign_email_yaml, sign_email_yaml_named,
};

// Verification: one-call API + two-step API + content-only API.
// `_named` variants accept a custom attachment filename.
pub use verify::{
    inline_email_presentation_matches, normalize_algorithm, verify_email, verify_email_content,
    verify_email_document, verify_email_document_named, verify_email_html, verify_email_html_named,
    verify_email_named, verify_email_yaml, verify_email_yaml_named,
    verify_html_inline_email_content, verify_html_inline_email_document, verify_signed_email,
};

// Attachment operations (needed by HAI API to peek at doc before full verify).
pub use attachment::{
    DEFAULT_JACS_SIGNATURE_FILENAME, JACS_SIGNATURE_FILENAME, add_jacs_attachment,
    add_jacs_attachment_named, get_jacs_attachment, get_jacs_attachment_named,
    remove_jacs_attachment, remove_jacs_attachment_named,
};

// Canonicalization utilities (needed by fixture conformance tests).
pub use canonicalize::{canonicalize_header, extract_email_parts};
pub use strict_mime::extract_v4_email_parts;

// Transport detection for migration from attachment-based email signatures to
// HTML-inline signatures.
pub use result::{
    EmailVerificationReason, EmailVerificationStatus, SignedEmailVerificationResult,
    VerificationMode,
};
pub use transport::{
    HAI_BANNER_ALT, HAI_BANNER_CID, HAI_BANNER_CONTENT_DISPOSITION, HAI_BANNER_CONTENT_ID_HEADER,
    HAI_BANNER_CONTENT_TYPE, HAI_BANNER_FILENAME, HAI_HIDDEN_ENVELOPE_MAX_BYTES,
    HAI_JACS_ENVELOPE_MARKER, HAI_JACS_ENVELOPE_SCRIPT_PREFIX, HAI_JACS_ENVELOPE_SCRIPT_TYPE,
    HAI_LOGO_ALT, HAI_LOGO_CID, HAI_LOGO_CONTENT_DISPOSITION, HAI_LOGO_CONTENT_ID_HEADER,
    HAI_LOGO_CONTENT_TYPE, HAI_LOGO_FILENAME, HAI_LOGO_PNG, HAI_LOGO_VERIFY_LINK_MARKER,
    HAI_TEMPLATE_VERSION_ATTR, HAI_VERIFY_FOOTER_MARKER, HAI_VERIFY_FOOTER_TEXT_PREFIX,
    HAI_VERIFY_LINK_MARKER, INLINE_BRAND_ATTR, INLINE_TEMPLATE_ATTR, InlineEmailTags,
    InlineEmailTemplateVersion, InlineLogoPart, JACS_ENVELOPE_MARKER, JACS_TEMPLATE_VERSION_ATTR,
    MAX_INLINE_TAG_CHARS, SignedEmailTransport, SignedLogoPng, StrippedInlineEmailArtifacts,
    detect_signed_email_transport, embed_jacs_header_in_logo_png, escape_html_attr,
    escape_html_text, extract_inline_logo_part, extract_jacs_header_from_logo_png,
    extract_topmost_inline_jacs_envelope, extract_topmost_inline_jacs_envelope_from_html,
    html_bodies_equivalent, inline_email_tags, inline_email_template_version,
    inline_envelope_marker, inline_signed_html_preimage, normalize_html_for_equivalence,
    remove_inline_signature_artifacts, render_inline_email_message_body,
    render_inline_email_message_main, strip_inline_signature_artifacts_from_html,
};

/// Trait for types that can sign and verify JACS documents.
///
/// This decouples email signing/verification from the concrete `SimpleAgent`
/// type, allowing any wrapper or alternative agent implementation to be used
/// with `sign_email()`, `verify_email_document()`, and `verify_email()`.
///
/// `SimpleAgent` implements this trait by delegating to its existing methods.
pub trait JacsSigner {
    /// Create a signed JACS document from the given content.
    ///
    /// Wraps `data` in a JACS document structure and signs it with the
    /// agent's private key.
    fn sign_message(&self, data: &serde_json::Value) -> Result<SignedDocument, JacsError>;

    /// Verify a signed JACS document using the provided public key.
    ///
    /// Validates the cryptographic signature and hash integrity of a
    /// previously signed JACS document.
    fn verify_with_key(
        &self,
        signed_document: &str,
        public_key: Vec<u8>,
    ) -> Result<VerificationResult, JacsError>;
}

impl JacsSigner for crate::simple::SimpleAgent {
    fn sign_message(&self, data: &serde_json::Value) -> Result<SignedDocument, JacsError> {
        // Delegate to the existing SimpleAgent method.
        crate::simple::SimpleAgent::sign_message(self, data)
    }

    fn verify_with_key(
        &self,
        signed_document: &str,
        public_key: Vec<u8>,
    ) -> Result<VerificationResult, JacsError> {
        // Delegate to the existing SimpleAgent method.
        crate::simple::SimpleAgent::verify_with_key(self, signed_document, public_key)
    }
}

/// Shared mutex for email tests that involve signing/verification.
///
/// The JACS keystore reads process-global env vars at signing time.
/// This mutex must be held by all email tests that create agents and
/// sign/verify emails to prevent env var stomping between modules.
#[cfg(test)]
pub(crate) static EMAIL_TEST_MUTEX: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Restores process env vars on drop for email tests that temporarily override them.
#[cfg(test)]
pub(crate) struct EmailTestEnvGuard {
    previous: Vec<(&'static str, Option<String>)>,
}

#[cfg(test)]
impl EmailTestEnvGuard {
    pub(crate) fn set(vars: &[(&'static str, String)]) -> Self {
        let mut previous = Vec::with_capacity(vars.len());
        for (key, value) in vars {
            let prior = std::env::var(key).ok();
            previous.push((*key, prior));
            // SAFETY: Email tests hold EMAIL_TEST_MUTEX while mutating env vars.
            unsafe {
                std::env::set_var(key, value);
            }
        }
        Self { previous }
    }
}

#[cfg(test)]
impl Drop for EmailTestEnvGuard {
    fn drop(&mut self) {
        for (key, value) in &self.previous {
            // SAFETY: Email tests hold EMAIL_TEST_MUTEX while mutating env vars.
            unsafe {
                match value {
                    Some(v) => std::env::set_var(key, v),
                    None => std::env::remove_var(key),
                }
            }
        }
    }
}
