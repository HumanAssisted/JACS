"""
JACS Type Definitions

Python dataclasses that mirror the Rust simple API types.
These provide type hints and structure for the simplified API.
"""

from dataclasses import dataclass, field
from typing import Optional, List, Dict, Any


@dataclass
class AgentInfo:
    """Information about a loaded JACS agent.

    Attributes:
        agent_id: Unique identifier for the agent (UUID format)
        version: Agent version string
        name: Optional human-readable agent name
        public_key_hash: Hash of the agent's public key for verification
        created_at: ISO 8601 timestamp of agent creation
        algorithm: Cryptographic algorithm used (default: "pq2025")
        config_path: Path to the loaded config file
        public_key_path: Path to the public key file
        private_key_path: Path to the encrypted private key file
        data_directory: Data storage directory
        key_directory: Key directory
        domain: Agent domain when configured
        dns_record: The DNS TXT record to publish, when the agent was created with
            a domain, as a whole zone-file line. It does not belong in the value
            field of a DNS provider: use the next two attributes there.
        dns_record_name: Name of that record, e.g. "_v1.agent.jacs.example.com"
        dns_record_value: Bare TXT value of that record, without quotation marks
    """
    agent_id: str
    version: str
    name: Optional[str] = None
    public_key_hash: str = ""
    created_at: str = ""
    algorithm: str = "pq2025"
    config_path: Optional[str] = None
    public_key_path: Optional[str] = None
    private_key_path: Optional[str] = None
    data_directory: Optional[str] = None
    key_directory: Optional[str] = None
    domain: str = ""
    dns_record: str = ""
    dns_record_name: str = ""
    dns_record_value: str = ""

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgentInfo":
        """Create AgentInfo from a dictionary."""
        return cls(
            agent_id=data.get("agent_id", ""),
            version=data.get("version", ""),
            name=data.get("name"),
            public_key_hash=data.get("public_key_hash", ""),
            created_at=data.get("created_at", ""),
            algorithm=data.get("algorithm", "pq2025"),
            config_path=data.get("config_path"),
            public_key_path=data.get("public_key_path"),
            private_key_path=data.get("private_key_path"),
            data_directory=data.get("data_directory"),
            key_directory=data.get("key_directory"),
            domain=data.get("domain", ""),
            dns_record=data.get("dns_record", ""),
            dns_record_name=data.get("dns_record_name", ""),
            dns_record_value=data.get("dns_record_value", ""),
        )


@dataclass
class Attachment:
    """File attachment with content hash for integrity verification.

    Attributes:
        filename: Original filename
        mime_type: MIME type of the content
        content_hash: SHA-256 hash of the file content
        content: Base64-encoded file content (if embedded)
        size_bytes: Size of the original file in bytes
    """
    filename: str
    mime_type: str
    content_hash: str
    content: Optional[str] = None
    size_bytes: int = 0

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "Attachment":
        """Create Attachment from a dictionary."""
        return cls(
            filename=data.get("filename", ""),
            mime_type=data.get("mime_type", "application/octet-stream"),
            content_hash=data.get("content_hash", ""),
            content=data.get("content"),
            size_bytes=data.get("size_bytes", 0),
        )


@dataclass
class SignedDocument:
    """A cryptographically signed JACS document.

    Attributes:
        document_id: Unique document identifier
        version: Document version
        content_hash: Hash of the document content for integrity verification
        signature: Base64-encoded cryptographic signature
        signer_id: ID of the agent that signed the document
        signed_at: ISO 8601 timestamp when the document was signed
        payload: The signed content (message text or structured data)
        attachments: List of file attachments (for file signing)
        raw_json: The complete JSON document as a string
    """
    document_id: str
    version: str
    content_hash: str
    signature: str
    signer_id: str
    signed_at: str
    payload: Any = None
    attachments: List[Attachment] = field(default_factory=list)
    raw_json: str = ""

    @property
    def raw(self) -> str:
        """Alias for raw_json (for API consistency with Node.js)."""
        return self.raw_json

    @property
    def agent_id(self) -> str:
        """Alias for signer_id (for API consistency with Node.js)."""
        return self.signer_id

    @property
    def timestamp(self) -> str:
        """Alias for signed_at (for API consistency with Node.js)."""
        return self.signed_at

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SignedDocument":
        """Create SignedDocument from a dictionary."""
        attachments = [
            Attachment.from_dict(a) if isinstance(a, dict) else a
            for a in data.get("attachments", [])
        ]
        return cls(
            document_id=data.get("document_id", data.get("id", "")),
            version=data.get("version", ""),
            content_hash=data.get("content_hash", ""),
            signature=data.get("signature", ""),
            signer_id=data.get("signer_id", ""),
            signed_at=data.get("signed_at", ""),
            payload=data.get("payload"),
            attachments=attachments,
            raw_json=data.get("raw_json", ""),
        )

    def to_json(self) -> str:
        """Return the raw JSON representation of the signed document."""
        return self.raw_json


@dataclass
class VerificationResult:
    """Result of verifying a signed document or agent.

    Attributes:
        valid: True if verification succeeded
        signer_id: ID of the signing agent
        signer_public_key_hash: Hash of the signer's public key
        content_hash_valid: True if content hash matches
        signature_valid: True if cryptographic signature is valid
        timestamp: When the document was signed (ISO 8601)
        errors: List of error messages if verification failed
        attachments: List of file attachments in the document
        unsigned_sections: Names of the top-level sections of a valid document
            that its signature does not cover, such as ``jacsAgreement`` and
            ``jacsRegistration``: others can add or change them. An agreement
            has its own signatures, see ``check_agreement``.
    """
    valid: bool
    signer_id: str = ""
    signer_public_key_hash: str = ""
    content_hash_valid: bool = False
    signature_valid: bool = False
    timestamp: str = ""
    errors: List[str] = field(default_factory=list)
    attachments: List[Attachment] = field(default_factory=list)
    identity_binding_status: str = "unavailable"
    unsigned_sections: List[str] = field(default_factory=list)

    @property
    def identity_bound(self) -> bool:
        """Local explicit enrollment matched; not Current/purpose authorization."""
        return self.valid is True and self.identity_binding_status == "locally_enrolled"

    @property
    def error(self) -> Optional[str]:
        """Return first error message (for backwards compatibility)."""
        return self.errors[0] if self.errors else None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "VerificationResult":
        """Create VerificationResult from a dictionary."""
        valid = data.get("valid") is True
        errors = data.get("errors", [])
        if not errors and data.get("error"):
            errors = [data.get("error")]
        attachments = [
            Attachment.from_dict(a) if isinstance(a, dict) else a
            for a in data.get("attachments", [])
        ]
        return cls(
            valid=valid,
            identity_binding_status=(
                "locally_enrolled" if valid and data.get("identity_binding_status") == "locally_enrolled"
                else "unavailable"
            ),
            signer_id=data.get("signer_id", "") if valid else "",
            signer_public_key_hash=(
                data.get("signer_public_key_hash", "") if valid else ""
            ),
            content_hash_valid=data.get("content_hash_valid") is True,
            signature_valid=data.get("signature_valid") is True,
            timestamp=data.get("timestamp", "") if valid else "",
            errors=errors,
            attachments=attachments,
            unsigned_sections=(data.get("unsigned_sections") or []) if valid else [],
        )

    @classmethod
    def success(
        cls,
        signer_id: str,
        public_key_hash: str,
        timestamp: str = ""
    ) -> "VerificationResult":
        """Create a successful verification result."""
        return cls(
            valid=True,
            signer_id=signer_id,
            signer_public_key_hash=public_key_hash,
            content_hash_valid=True,
            signature_valid=True,
            timestamp=timestamp,
        )

    @classmethod
    def failure(cls, error: str) -> "VerificationResult":
        """Create a failed verification result."""
        return cls(
            valid=False,
            errors=[error] if error else [],
        )


# Error types for better error handling
class JacsError(Exception):
    """Base exception for JACS errors."""
    pass


class ConfigError(JacsError):
    """Configuration file not found or invalid."""
    pass


class AgentNotLoadedError(JacsError):
    """No agent is currently loaded."""
    pass


class SigningError(JacsError):
    """Failed to sign a document or message."""
    pass


class VerificationError(JacsError):
    """Signature or hash verification failed."""
    pass


class TrustError(JacsError):
    """Trust store operation failed."""
    pass


class KeyNotFoundError(JacsError):
    """Public key not found for the specified agent."""
    pass


class NetworkError(JacsError):
    """Network error when fetching remote keys."""
    pass


# ``MissingSignatureError`` — the native Rust module exposes a PyO3-created
# exception at ``jacs.MissingSignatureError`` (raised by strict-mode
# verify_text / verify_image bindings — PRD §4.1.2, C1). We want:
#   1. ``isinstance(e, MissingSignatureError)`` to work for native-raised errors.
#   2. ``issubclass(MissingSignatureError, JacsError)`` to pass (ergonomic:
#      user code can catch all JACS errors with a single ``except JacsError``).
#
# Both constraints are satisfied by subclassing the native class and mixing in
# ``JacsError``. The resulting class is what every import path returns.
try:
    from jacs.jacs import MissingSignatureError as _NativeMissingSignatureError  # type: ignore[attr-defined]

    class MissingSignatureError(_NativeMissingSignatureError, JacsError):  # type: ignore[misc,valid-type]
        """No JACS signature found in the target (e.g. inline text, image).

        Raised only by **strict-mode** verify bindings
        (``verify_text(..., strict=True)``, ``verify_image(..., strict=True)``).
        In **permissive mode** (default) bindings return a typed
        ``missing_signature`` status instead of raising.

        Inherits from both the native PyO3 exception (so native strict-mode
        raises can be caught by this Python class via ``isinstance``) and from
        :class:`JacsError` (so a single ``except JacsError`` catches all JACS
        errors).
        """

        pass
except ImportError:  # pragma: no cover — fallback when native module unavailable
    class MissingSignatureError(JacsError):  # type: ignore[no-redef]
        """Fallback used only during docs generation / static analysis."""

        pass


# ---------------------------------------------------------------------------
# Inline text + media result types (Task 10 — PRD §3.1 / §3.2).
# ---------------------------------------------------------------------------


@dataclass
class SignatureEntry:
    """One entry from :class:`VerifyTextResult.signatures`.

    ``status`` is one of ``valid`` | ``invalid_signature`` | ``hash_mismatch``
    | ``key_not_found`` | ``unsupported_algorithm`` | ``malformed``.
    """

    signer_id: str
    algorithm: str
    timestamp: str
    status: str


@dataclass
class SignTextResult:
    """Result of :meth:`jacs.client.JacsClient.sign_text`."""

    file_path: str
    signer_id: str
    backup_path: Optional[str] = None


@dataclass
class VerifyTextResult:
    """Result of :meth:`jacs.client.JacsClient.verify_text`.

    Check ``valid``, and the ``signer_id`` of the entries, before relying on a
    file. ``valid`` is true when every signature is valid for the text as it is
    now. If a later signer changed the text, look for the entries whose own
    status is ``valid``.

    ``status`` is one of ``signed`` | ``hash_mismatch`` | ``invalid_signature``
    | ``missing_signature`` | ``malformed``. ``signed`` alone is no proof: the
    signer's key can be unknown. Permissive-mode callers use ``status`` to branch
    on outcomes without try/except. Strict-mode callers instead catch
    :class:`MissingSignatureError`.
    """

    status: str
    signatures: List[SignatureEntry] = field(default_factory=list)
    valid: bool = False


@dataclass
class SignImageResult:
    """Result of :meth:`jacs.client.JacsClient.sign_image`.

    ``robust`` says whether the signature is robust. It is ``False`` for a JPEG,
    also with ``robust=True``: compression would destroy a signature in the
    pixels, so a JPEG gets a standard one in its metadata.

    ``unsigned_display_data`` is empty, except for a robust signature of a very
    small picture. Then it names what the signature has no room to cover, so
    that others can change it: ``size`` (width and height), and ``color``,
    ``orientation`` and ``pixel_shape`` if the file has them.
    """

    out_path: str
    signer_id: str
    format: str
    robust: bool = False
    unsigned_display_data: List[str] = field(default_factory=list)


@dataclass
class VerifyImageResult:
    """Result of :meth:`jacs.client.JacsClient.verify_image`.

    ``status`` is one of ``valid`` | ``invalid_signature`` | ``hash_mismatch``
    | ``missing_signature`` | ``key_not_found`` | ``unsupported_format``, or
    for a malformed signature a dict with the reason, ``{"malformed": "..."}``.

    A robust signature covers the pixels, and the colour data, rotation and
    pixel shape that the file had when it was signed:

    ``unsigned_display_data`` names what the file shows or holds and the
    signature does not cover: ``color``, ``orientation``, ``pixel_shape``,
    ``chunk:`` with the type of a PNG chunk, or ``trailing_data``. With the
    status ``valid`` the pixels are the signed ones, and others can have added
    this data; ``strict=True`` refuses the file. With ``hash_mismatch`` it can
    be the reason: it was added or changed after signing.

    ``missing_display_data`` names signed data that the file does not have any
    more. Services that strip metadata remove it.
    """

    status: str
    signer_id: Optional[str] = None
    format: Optional[str] = None
    unsigned_display_data: List[str] = field(default_factory=list)
    missing_display_data: List[str] = field(default_factory=list)


@dataclass
class PublicKeyInfo:
    """Information about a fetched public key.

    This type represents the result of fetching a public key from
    a remote key service or DNS.

    Attributes:
        public_key: Raw public key bytes (DER encoded)
        algorithm: Cryptographic algorithm (e.g., "ed25519", "pq2025")
        public_key_hash: SHA-256 hash of the public key
        agent_id: The agent ID this key belongs to
        version: The version of the key
    """
    public_key: bytes
    algorithm: str
    public_key_hash: str
    agent_id: str
    version: str

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "PublicKeyInfo":
        """Create PublicKeyInfo from a dictionary."""
        public_key = data.get("public_key", b"")
        # Handle case where public_key might be passed as bytes or as a list of ints
        if isinstance(public_key, list):
            public_key = bytes(public_key)
        return cls(
            public_key=public_key,
            algorithm=data.get("algorithm", ""),
            public_key_hash=data.get("public_key_hash", ""),
            agent_id=data.get("agent_id", ""),
            version=data.get("version", ""),
        )


@dataclass
class SignerStatus:
    """Status of a single signer in a multi-party agreement.

    Attributes:
        agent_id: Unique identifier of the signing agent
        signed: Whether this agent has signed the agreement
        signed_at: ISO 8601 timestamp when the agent signed (if signed)
    """
    agent_id: str
    signed: bool
    signed_at: Optional[str] = None

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "SignerStatus":
        """Create SignerStatus from a dictionary."""
        return cls(
            agent_id=data.get("agent_id", data.get("agentId", "")),
            signed=data.get("signed") is True,
            signed_at=data.get("signed_at", data.get("signedAt")),
        )


@dataclass
class AgreementStatus:
    """Status of a multi-party agreement.

    Attributes:
        complete: Whether all required parties have signed
        signers: List of signer statuses
        pending: List of agent IDs that haven't signed yet
    """
    complete: bool
    signers: List[SignerStatus]
    pending: List[str]

    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> "AgreementStatus":
        """Create AgreementStatus from a dictionary."""
        signers = [
            SignerStatus.from_dict(s) if isinstance(s, dict) else s
            for s in data.get("signers", [])
        ]
        return cls(
            complete=data.get("complete") is True,
            signers=signers,
            pending=data.get("pending", []),
        )


__all__ = [
    "AgentInfo",
    "Attachment",
    "SignedDocument",
    "VerificationResult",
    "SignerStatus",
    "AgreementStatus",
    "PublicKeyInfo",
    "JacsError",
    "ConfigError",
    "AgentNotLoadedError",
    "SigningError",
    "VerificationError",
    "TrustError",
    "KeyNotFoundError",
    "NetworkError",
]
