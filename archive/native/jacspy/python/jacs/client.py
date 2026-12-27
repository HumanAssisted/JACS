"""
JACS Client — Instance-based API

A class-based interface that wraps its own JacsAgent, allowing multiple
clients to coexist in a single process with independent loaded state.

Example:
    from jacs.client import JacsClient

    client = JacsClient.quickstart(name="my-agent", domain="agent.example.com")
    signed = client.sign_message({"hello": "world"})
    result = client.verify(signed.raw_json)
    assert result.valid
"""

import json
import logging
import os
import threading
from typing import TYPE_CHECKING, Any, List, Optional, Union

if TYPE_CHECKING:
    from .a2a import A2AAgentCard, JACSA2AIntegration

from .types import (
    AgentInfo,
    AgreementStatus,
    Attachment,
    JacsError,
    ConfigError,
    AgentNotLoadedError,
    SignedDocument,
    SigningError,
    VerificationError,
    VerificationResult,
)
from ._runtime import EphemeralAgentAdapter
from ._verification import (
    authenticated_signature_metadata,
    normalize_attestation_verification_result,
    unsigned_sections,
)

logger = logging.getLogger("jacs.client")

# ---------------------------------------------------------------------------
# Rust binding imports (same pattern as simple.py)
# ---------------------------------------------------------------------------
try:
    from . import JacsAgent as _JacsAgent
    from . import SimpleAgent as _SimpleAgent
    from .jacs import trust_agent as _trust_agent
    from .jacs import trust_agent_with_key as _trust_agent_with_key
    from .jacs import list_trusted_agents as _list_trusted_agents
    from .jacs import untrust_agent as _untrust_agent
    from .jacs import is_trusted as _is_trusted
    from .jacs import get_trusted_agent as _get_trusted_agent
    from .jacs import audit as _audit
    from .jacs import (
        quickstart_private_key_password as _quickstart_private_key_password_native,
    )
    from .jacs import resolve_private_key_password as _resolve_private_key_password_native
except ImportError:
    import jacs as _jacs_module  # type: ignore[no-redef]

    _JacsAgent = _jacs_module.JacsAgent  # type: ignore[misc]
    _SimpleAgent = _jacs_module.SimpleAgent  # type: ignore[misc]
    _trust_agent = _jacs_module.trust_agent
    _trust_agent_with_key = _jacs_module.trust_agent_with_key
    _list_trusted_agents = _jacs_module.list_trusted_agents
    _untrust_agent = _jacs_module.untrust_agent
    _is_trusted = _jacs_module.is_trusted
    _get_trusted_agent = _jacs_module.get_trusted_agent
    _audit = _jacs_module.audit
    _quickstart_private_key_password_native = _jacs_module.quickstart_private_key_password
    _resolve_private_key_password_native = _jacs_module.resolve_private_key_password


# Only one quickstart() at a time looks for a config and creates the agent.
_quickstart_lock = threading.Lock()
_client_lifecycle_lock = threading.Lock()


def _renew_client_locks() -> None:
    """A forked child does not have the thread that held these locks."""
    global _quickstart_lock, _client_lifecycle_lock
    _quickstart_lock = threading.Lock()
    _client_lifecycle_lock = threading.Lock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_renew_client_locks)


def _resolve_strict(explicit: Optional[bool]) -> bool:
    if explicit is not None:
        return explicit
    return os.environ.get("JACS_STRICT_MODE", "").lower() in ("true", "1")


def _resolve_create_directories(
    config_path: str,
    data_directory: str = "./jacs_data",
    key_directory: str = "./jacs_keys",
) -> tuple[str, str]:
    config_dir = os.path.dirname(os.path.abspath(config_path))
    cwd = os.path.abspath(os.getcwd())
    if config_dir != cwd:
        if data_directory == "./jacs_data":
            data_directory = os.path.join(config_dir, "jacs_data")
        if key_directory == "./jacs_keys":
            key_directory = os.path.join(config_dir, "jacs_keys")
    return data_directory, key_directory


def _resolve_private_key_password(
    config_path: Optional[str] = None,
    explicit_password: Optional[str] = None,
    key_directory: Optional[str] = None,
) -> str:
    resolved_config_path = os.path.abspath(config_path) if config_path else None
    return _resolve_private_key_password_native(
        config_path=resolved_config_path,
        key_directory=key_directory,
        explicit_password=explicit_password,
    )


def _quickstart_private_key_password(
    config_path: Optional[str] = None, key_directory: Optional[str] = None
) -> str:
    resolved_config_path = os.path.abspath(config_path) if config_path else None
    return _quickstart_private_key_password_native(
        config_path=resolved_config_path,
        key_directory=key_directory,
    )


def _is_config_not_found_error(error: Exception) -> bool:
    return "config file not found" in str(error).lower()


def _discard_simple_agent(agent: Any) -> None:
    """Wipe any unlocked key on an auxiliary SimpleAgent before dropping it."""
    if agent is None:
        return
    try:
        agent.set_keep_key_unlocked(False)
    except Exception:
        pass


def _parse_signed_document(json_str: str) -> SignedDocument:
    """Parse a raw JSON string returned by Rust into a SignedDocument."""
    try:
        data = json.loads(json_str)
    except json.JSONDecodeError as e:
        raise JacsError(f"Invalid JSON document: {e}")

    doc_id = data.get("id", data.get("jacsId", ""))
    version = data.get("jacsVersion", data.get("version", ""))
    sig_info = data.get("jacsSignature", {})
    hash_info = data.get("jacsHash", {})

    attachments = []
    for f in data.get("jacsFiles", []):
        attachments.append(
            Attachment(
                filename=f.get("filename", f.get("path", "")),
                mime_type=f.get("mimeType", f.get("mimetype", "application/octet-stream")),
                content_hash=f.get("sha256", ""),
                content=f.get("content", f.get("contents")),
                size_bytes=f.get("size", f.get("sizeBytes", 0)),
            )
        )

    return SignedDocument(
        document_id=doc_id,
        version=version,
        content_hash=hash_info.get("hash", ""),
        signature=sig_info.get("signature", ""),
        signer_id=sig_info.get("agentId", sig_info.get("agentID", "")),
        signed_at=sig_info.get("date", ""),
        payload=data.get("jacsDocument", data.get("payload", data)),
        attachments=attachments,
        raw_json=json_str,
    )


class JacsClient:
    """Instance-based JACS client.

    Each JacsClient wraps its own JacsAgent and loaded agent state.
    Multiple clients can coexist in a single Python process.

    Usage:
        client = JacsClient("./jacs.config.json")
        signed = client.sign_message({"key": "value"})
        result = client.verify(signed.raw_json)

    Context manager:
        with JacsClient.quickstart(name="my-agent", domain="agent.example.com") as client:
            signed = client.sign_message("hi")
    """

    def __init__(
        self,
        config_path: Optional[str] = None,
        algorithm: Optional[str] = None,
        strict: Optional[bool] = None,
    ) -> None:
        self._strict = _resolve_strict(strict)
        self._agent: _JacsAgent = _JacsAgent()
        self._agent_info: Optional[AgentInfo] = None
        self._private_key_password: Optional[str] = None

        if config_path is not None:
            self._load_from_config(config_path)

    # ------------------------------------------------------------------
    # Factory classmethods
    # ------------------------------------------------------------------

    @classmethod
    def quickstart(
        cls,
        name: str,
        domain: str,
        description: Optional[str] = None,
        algorithm: Optional[str] = None,
        config_path: Optional[str] = None,
        strict: Optional[bool] = None,
    ) -> "JacsClient":
        """Create or load an agent with minimal configuration.

        If a config file exists, it is loaded; otherwise a new persistent
        agent is created on disk (keys + config).
        """
        if not isinstance(name, str) or not name.strip():
            raise ConfigError("JacsClient.quickstart() requires a non-empty 'name'.")
        if not isinstance(domain, str) or not domain.strip():
            raise ConfigError("JacsClient.quickstart() requires a non-empty 'domain'.")

        cfg_path = config_path or "./jacs.config.json"
        instance = cls.__new__(cls)
        instance._strict = _resolve_strict(strict)
        instance._agent = _JacsAgent()
        instance._agent_info = None
        instance._private_key_password = None

        with _quickstart_lock:
            try:
                instance._load_from_config(cfg_path)
                return instance
            except Exception as e:
                if not _is_config_not_found_error(e):
                    raise

            data_dir, key_dir = _resolve_create_directories(cfg_path)

            password = _quickstart_private_key_password(cfg_path, key_dir)

            algo = algorithm or "pq2025"
            created_simple, created = _SimpleAgent.create_agent(
                name=name,
                password=password,
                algorithm=algo,
                data_directory=data_dir,
                key_directory=key_dir,
                config_path=cfg_path,
                description=description or "",
                domain=domain,
                default_storage="fs",
            )
            _discard_simple_agent(created_simple)

            instance._private_key_password = password
            instance._load_from_config(cfg_path, password=password)
            # Only copy the creation DNS record when the loaded effective domain still
            # matches creation; if an environment override (e.g. JACS_AGENT_DOMAIN)
            # changed the domain, recompute structured setup instructions for the
            # effective domain instead.
            effective_domain = getattr(instance._agent_info, "domain", "") or ""
            if effective_domain == (domain or ""):
                for field in ("dns_record", "dns_record_name", "dns_record_value"):
                    setattr(instance._agent_info, field, created.get(field, ""))
            elif effective_domain:
                try:
                    setup = json.loads(
                        instance._agent.get_setup_instructions(effective_domain, 3600)
                    )
                    instance._agent_info.dns_record = setup.get("dns_record_bind", "")
                    instance._agent_info.dns_record_name = setup.get("dns_owner", "")
                    instance._agent_info.dns_record_value = setup.get("dns_record_value", "")
                except Exception:
                    pass

            return instance

    @classmethod
    def ephemeral(
        cls,
        algorithm: Optional[str] = None,
        strict: Optional[bool] = None,
    ) -> "JacsClient":
        """Create an ephemeral in-memory client (no files, no env vars).

        Ideal for tests.
        """
        instance = cls.__new__(cls)
        instance._strict = _resolve_strict(strict)
        instance._private_key_password = None

        native_agent, info_dict = _SimpleAgent.ephemeral(algorithm)
        # Wrap the SimpleAgent in an _EphemeralAgentAdapter so the
        # JacsClient methods that call JacsAgent APIs still work.
        instance._agent = EphemeralAgentAdapter(native_agent)
        instance._agent_info = AgentInfo(
            agent_id=info_dict.get("agent_id", ""),
            version=info_dict.get("version", ""),
            name=info_dict.get("name", "ephemeral"),
            algorithm=info_dict.get("algorithm", "pq2025"),
            config_path="",
            public_key_path="",
            private_key_path="",
            data_directory="",
            key_directory="",
            domain="",
            dns_record="",
        )
        return instance

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _load_from_config(self, config_path: str, password: Optional[str] = None) -> None:
        resolved_config_path = os.path.abspath(config_path)
        try:
            self._private_key_password = (
                _resolve_private_key_password(resolved_config_path, password) or None
            )
            self._agent.set_private_key_password(self._private_key_password)
            info_json = self._agent.load_with_info(resolved_config_path)
            self._agent_info = AgentInfo.from_dict(json.loads(info_json))
        except Exception as e:
            message = str(e)
            if _is_config_not_found_error(e):
                raise ConfigError(message) from e
            raise JacsError(f"Failed to load agent: {message}") from e

    def _require_agent(self):
        if self._agent is None:
            raise AgentNotLoadedError("No agent loaded on this JacsClient instance.")
        return self._agent

    def _call_with_password(self, func, *args, **kwargs):
        return func(*args, **kwargs)

    # ------------------------------------------------------------------
    # Properties
    # ------------------------------------------------------------------

    @property
    def agent_id(self) -> str:
        if self._agent_info is None:
            raise AgentNotLoadedError("No agent loaded.")
        return self._agent_info.agent_id

    @property
    def name(self) -> Optional[str]:
        if self._agent_info is None:
            raise AgentNotLoadedError("No agent loaded.")
        return self._agent_info.name

    # ------------------------------------------------------------------
    # Context manager
    # ------------------------------------------------------------------

    def __enter__(self) -> "JacsClient":
        return self

    def __exit__(self, exc_type, exc_val, exc_tb) -> None:
        self.reset()

    # ------------------------------------------------------------------
    # Lifecycle
    # ------------------------------------------------------------------

    def reset(self) -> None:
        """Clear internal state. After calling reset() the client is
        no longer usable until re-initialised."""
        with _client_lifecycle_lock:
            agent = self._agent
            self._agent = None  # type: ignore[assignment]
            self._agent_info = None
            self._private_key_password = None
            if agent is not None:
                # Something else may still refer to the agent.
                agent.set_keep_key_unlocked(False)
                try:
                    agent.set_private_key_password(None)
                except Exception:
                    pass

    def forget_unlocked_key(self) -> None:
        """Wipe the unlocked private key from memory at once.

        There is one only after ``set_keep_key_unlocked(True)`` or with
        ``JACS_KEEP_KEY_UNLOCKED=true``. The next signature unlocks the key from
        the password again.
        """
        with _client_lifecycle_lock:
            self._require_agent().forget_unlocked_key()

    def set_keep_key_unlocked(self, keep: bool) -> None:
        """Keep the unlocked private key in memory between signatures, or not.

        It is off by default: the key is unlocked for each signature and wiped
        right after it. On, signing is much faster, but whoever can read the
        memory of the process can find the key there at any time. The password
        is still needed for every signature.

        ``JACS_KEEP_KEY_UNLOCKED=true`` switches it on for all agents of the
        process; any other value of that variable forbids it for all of them.
        """
        with _client_lifecycle_lock:
            self._require_agent().set_keep_key_unlocked(keep)

    # ------------------------------------------------------------------
    # Signing
    # ------------------------------------------------------------------

    def sign_message(self, data: Any) -> SignedDocument:
        """Sign arbitrary data and return a SignedDocument."""
        agent = self._require_agent()
        try:
            doc_json = json.dumps(
                {"jacsDocument": {"type": "message", "content": data}}
            )
            result = self._call_with_password(
                agent.create_document,
                document_string=doc_json,
                custom_schema=None,
                outputfilename=None,
                no_save=True,
                attachments=None,
                embed=None,
            )
            return _parse_signed_document(result)
        except Exception as e:
            raise SigningError(f"Failed to sign message: {e}")

    def sign_file(self, path: str, embed: bool = False) -> SignedDocument:
        """Sign a file with optional content embedding."""
        agent = self._require_agent()
        try:
            doc_json = json.dumps(
                {
                    "jacsDocument": {
                        "type": "file",
                        "filename": os.path.basename(path),
                    }
                }
            )
            result = self._call_with_password(
                agent.create_document,
                document_string=doc_json,
                custom_schema=None,
                outputfilename=None,
                no_save=True,
                attachments=path,
                embed=embed,
            )
            return _parse_signed_document(result)
        except Exception as e:
            raise SigningError(f"Failed to sign file: {e}")

    # ------------------------------------------------------------------
    # Inline text + media (Task 10 — PRD §3.1 / §3.2)
    # ------------------------------------------------------------------

    def sign_text(self, file_path: str, *, no_backup: bool = False):
        """Sign a text/markdown file in place with an inline JACS signature block.

        Returns a :class:`SignTextResult` with ``file_path``, ``signer_id`` and
        ``backup_path`` populated.
        """
        from .types import SignTextResult

        agent = self._require_agent()
        info = self._agent_info
        fallback_agent_id = info.agent_id if info is not None else ""
        try:
            outcome = agent.sign_text(file_path, no_backup=no_backup)
        except Exception as e:
            raise SigningError(f"Failed to sign text file {file_path}: {e}")
        path = outcome.get("path", file_path)
        signer_id = outcome.get("signer_id") or fallback_agent_id
        return SignTextResult(
            file_path=path,
            signer_id=signer_id,
            backup_path=outcome.get("backup_path"),
        )

    def sign_text_file(self, file_path: str, *, no_backup: bool = False):
        """Parity alias for :meth:`sign_text` (matches ``sign_text_file_json``)."""
        return self.sign_text(file_path, no_backup=no_backup)

    def verify_text(
        self,
        file_path: str,
        *,
        strict: bool = False,
        key_dir: Optional[str] = None,
    ):
        """Verify inline JACS signatures in a text/markdown file (PRD §4.1, C1).

        Check ``valid`` on the result, and who signed, before relying on the
        file: ``status == 'signed'`` alone does not mean that a signature is valid.

        In permissive mode (default), files without a signature return a
        :class:`VerifyTextResult` with ``status='missing_signature'`` rather than
        raising. In strict mode (``strict=True``), the same case raises
        :class:`MissingSignatureError`.
        """
        from .types import VerifyTextResult, SignatureEntry

        agent = self._require_agent()
        # Strict-mode MissingSignatureError propagates out unmodified from the
        # native PyO3 layer — catch it in a dedicated except-branch so we can
        # re-raise without wrapping it into JacsError.
        result = agent.verify_text(file_path, strict=strict, key_dir=key_dir)
        signatures = [
            SignatureEntry(
                signer_id=s.get("signer_id", ""),
                algorithm=s.get("algorithm", ""),
                timestamp=s.get("timestamp", ""),
                status=s.get("status", ""),
            )
            for s in result.get("signatures", [])
        ]
        return VerifyTextResult(
            status=result.get("status", "malformed"),
            signatures=signatures,
            valid=result.get("valid", False),
        )

    def verify_text_file(
        self,
        file_path: str,
        *,
        strict: bool = False,
        key_dir: Optional[str] = None,
    ):
        """Parity alias for :meth:`verify_text`."""
        return self.verify_text(file_path, strict=strict, key_dir=key_dir)

    def sign_image(
        self,
        input_path: str,
        output_path: str,
        *,
        robust: bool = False,
        format: Optional[str] = None,
        refuse_overwrite: bool = False,
    ):
        """Sign a PNG / JPEG / WebP image by embedding a JACS signature."""
        from .types import SignImageResult

        agent = self._require_agent()
        info = self._agent_info
        fallback_agent_id = info.agent_id if info is not None else ""
        try:
            outcome = agent.sign_image(
                input_path,
                output_path,
                robust=robust,
                format=format,
                refuse_overwrite=refuse_overwrite,
            )
        except Exception as e:
            raise SigningError(f"Failed to sign image {input_path}: {e}")
        return SignImageResult(
            out_path=outcome.get("out_path", output_path),
            signer_id=outcome.get("signer_id", fallback_agent_id),
            format=outcome.get("format", ""),
            robust=outcome.get("robust", robust),
            unsigned_display_data=outcome.get("unsigned_display_data") or [],
        )

    def verify_image(
        self,
        file_path: str,
        *,
        strict: bool = False,
        key_dir: Optional[str] = None,
        robust: bool = False,
    ):
        """Verify an embedded JACS signature in an image (PRD §4.2, C1).

        ``strict`` raises for a file without a signature, and does not accept
        data that a robust signature does not cover. See
        :class:`jacs.types.VerifyImageResult`.
        """
        from .types import VerifyImageResult

        agent = self._require_agent()
        # Strict-mode MissingSignatureError propagates out unmodified.
        result = agent.verify_image(
            file_path, strict=strict, key_dir=key_dir, robust=robust
        )
        return VerifyImageResult(
            status=result.get("status", "malformed"),
            signer_id=result.get("signer_id"),
            format=result.get("format"),
            unsigned_display_data=result.get("unsigned_display_data") or [],
            missing_display_data=result.get("missing_display_data") or [],
        )

    def extract_media_signature(
        self, file_path: str, *, raw_payload: bool = False
    ) -> Optional[str]:
        """Extract the JACS signature payload embedded in a signed image.

        Returns the decoded JACS signed-document JSON string by default, or
        the base64url wire form when ``raw_payload=True``. Returns ``None``
        when the image carries no JACS signature.
        """
        agent = self._require_agent()
        try:
            return agent.extract_media_signature(file_path, raw_payload=raw_payload)
        except Exception as e:
            raise JacsError(f"Failed to extract media signature from {file_path}: {e}")

    # ------------------------------------------------------------------
    # Verification
    # ------------------------------------------------------------------

    def verify(self, document: Union[str, dict, SignedDocument]) -> VerificationResult:
        """Verify a signed JACS document."""
        agent = self._require_agent()
        if isinstance(document, SignedDocument):
            doc_str = document.raw_json
        elif isinstance(document, dict):
            doc_str = json.dumps(document)
        else:
            doc_str = document

        try:
            is_valid = agent.verify_document(doc_str)
            doc_data = json.loads(doc_str)
            signer_id, signer_public_key_hash, timestamp = (
                authenticated_signature_metadata(
                    doc_data,
                    verified=is_valid is True,
                )
            )
            return VerificationResult(
                valid=is_valid is True,
                signer_id=signer_id,
                signer_public_key_hash=signer_public_key_hash,
                content_hash_valid=is_valid is True,
                signature_valid=is_valid is True,
                timestamp=timestamp,
                unsigned_sections=unsigned_sections(doc_data, verified=is_valid is True),
            )
        except Exception as e:
            if self._strict:
                raise VerificationError(f"Verification failed (strict mode): {e}") from e
            return VerificationResult(valid=False, errors=[str(e)])

    def verify_self(self) -> VerificationResult:
        """Verify this client's agent integrity."""
        agent = self._require_agent()
        try:
            if agent.verify_agent(None) is not True:
                raise VerificationError(
                    "Agent verification did not return literal true"
                )
            return VerificationResult(
                valid=True,
                signer_id=self._agent_info.agent_id if self._agent_info else "",
                content_hash_valid=True,
                signature_valid=True,
            )
        except Exception as e:
            if self._strict:
                raise VerificationError(f"Self-verification failed (strict mode): {e}") from e
            return VerificationResult(valid=False, errors=[str(e)])

    def verify_by_id(self, doc_id: str) -> VerificationResult:
        """Verify a document by its storage ID (uuid:version format)."""
        agent = self._require_agent()
        if ":" not in doc_id:
            raise JacsError(
                f"Document ID must be in 'uuid:version' format, got '{doc_id}'."
            )
        try:
            # Read it once, so that the result is about the document that was verified.
            doc_json = agent.get_document_by_id(doc_id)
            is_valid = agent.verify_document(doc_json)
            doc_data = json.loads(doc_json) if doc_json else None
            if not isinstance(doc_data, dict):
                doc_data = None
            signer_id, signer_public_key_hash, timestamp = (
                authenticated_signature_metadata(
                    doc_data,
                    verified=is_valid is True,
                )
            )
            return VerificationResult(
                valid=is_valid is True,
                signer_id=signer_id,
                signer_public_key_hash=signer_public_key_hash,
                content_hash_valid=is_valid is True,
                signature_valid=is_valid is True,
                timestamp=timestamp,
                unsigned_sections=unsigned_sections(doc_data, verified=is_valid is True),
            )
        except Exception as e:
            if self._strict:
                raise VerificationError(f"Verification failed (strict mode): {e}") from e
            return VerificationResult(valid=False, errors=[str(e)])

    # ------------------------------------------------------------------
    # Agreements
    # ------------------------------------------------------------------

    def create_agreement(
        self,
        document: Union[str, dict, SignedDocument],
        agent_ids: List[str],
        question: Optional[str] = None,
        context: Optional[str] = None,
        field_name: Optional[str] = None,
        timeout: Optional[str] = None,
        quorum: Optional[int] = None,
        required_algorithms: Optional[List[str]] = None,
        minimum_strength: Optional[str] = None,
    ) -> SignedDocument:
        """Create a multi-party agreement.

        Args:
            document: The document to create an agreement on
            agent_ids: List of agent IDs required to sign
            question: Optional purpose of the agreement
            context: Optional additional context
            field_name: Optional custom agreement field name
            timeout: Optional ISO 8601 deadline
            quorum: Optional minimum signatures required (M-of-N)
            required_algorithms: Optional list of accepted algorithms
            minimum_strength: Optional "classical" or "post-quantum"
        """
        agent = self._require_agent()
        if isinstance(document, SignedDocument):
            doc_str = document.raw_json
        elif isinstance(document, dict):
            doc_str = json.dumps(document)
        else:
            doc_str = document

        has_options = any(
            x is not None
            for x in (timeout, quorum, required_algorithms, minimum_strength)
        )

        try:
            if has_options:
                result = self._call_with_password(
                    agent.create_agreement_with_options,
                    doc_str,
                    agent_ids,
                    question=question,
                    context=context,
                    agreement_fieldname=field_name,
                    timeout=timeout,
                    quorum=quorum,
                    required_algorithms=required_algorithms,
                    minimum_strength=minimum_strength,
                )
            else:
                result = self._call_with_password(
                    agent.create_agreement,
                    doc_str,
                    agent_ids,
                    question,
                    context,
                    field_name,
                )
            return _parse_signed_document(result)
        except Exception as e:
            raise JacsError(f"Failed to create agreement: {e}")

    def sign_agreement(
        self,
        document: Union[str, dict, SignedDocument],
        agreement_fieldname: Optional[str] = None,
    ) -> SignedDocument:
        """Sign an existing agreement as this client's agent."""
        agent = self._require_agent()
        if isinstance(document, SignedDocument):
            doc_str = document.raw_json
        elif isinstance(document, dict):
            doc_str = json.dumps(document)
        else:
            doc_str = document

        try:
            result = self._call_with_password(
                agent.sign_agreement, doc_str, agreement_fieldname
            )
            return _parse_signed_document(result)
        except Exception as e:
            raise JacsError(f"Failed to sign agreement: {e}")

    def check_agreement(
        self,
        document: Union[str, dict, SignedDocument],
        agreement_fieldname: Optional[str] = None,
    ) -> AgreementStatus:
        """Check the status of a multi-party agreement."""
        agent = self._require_agent()
        if isinstance(document, SignedDocument):
            doc_str = document.raw_json
        elif isinstance(document, dict):
            doc_str = json.dumps(document)
        else:
            doc_str = document

        try:
            result_json = agent.check_agreement(doc_str, agreement_fieldname)
            result_data = json.loads(result_json)
            if not isinstance(result_data, dict):
                raise ValueError("agreement status result must be a JSON object")
            return AgreementStatus.from_dict(result_data)
        except json.JSONDecodeError as e:
            raise JacsError(f"Invalid agreement status response: {e}")
        except Exception as e:
            raise JacsError(f"Failed to check agreement: {e}")

    # ------------------------------------------------------------------
    # Trust store
    # ------------------------------------------------------------------

    def trust_agent(self, agent_json: str) -> str:
        return _trust_agent(agent_json)

    def trust_agent_with_key(self, agent_json: str, public_key_pem: str) -> str:
        if not public_key_pem or not public_key_pem.strip():
            raise JacsError("public_key_pem cannot be empty")
        return _trust_agent_with_key(agent_json, public_key_pem)

    def list_trusted_agents(self) -> List[str]:
        return _list_trusted_agents()

    def untrust_agent(self, agent_id: str) -> None:
        _untrust_agent(agent_id)

    def is_trusted(self, agent_id: str) -> bool:
        return _is_trusted(agent_id)

    def get_trusted_agent(self, agent_id: str) -> str:
        return _get_trusted_agent(agent_id)

    # ------------------------------------------------------------------
    # Agent management
    # ------------------------------------------------------------------

    def update_agent(self, data: Union[str, dict]) -> str:
        """Update the agent document with new data and re-sign it."""
        agent = self._require_agent()
        data_string = json.dumps(data) if isinstance(data, dict) else data
        try:
            return self._call_with_password(agent.update_agent, data_string)
        except Exception as e:
            raise JacsError(f"Failed to update agent: {e}")

    def update_document(
        self,
        doc_id: str,
        data: Union[str, dict],
        attachments: Optional[List[str]] = None,
        embed: bool = False,
    ) -> SignedDocument:
        """Update an existing document with new data and re-sign it."""
        agent = self._require_agent()
        data_string = json.dumps(data) if isinstance(data, dict) else data
        try:
            result = self._call_with_password(
                agent.update_document, doc_id, data_string, attachments, embed
            )
            return _parse_signed_document(result)
        except Exception as e:
            raise JacsError(f"Failed to update document: {e}")

    def rotate_keys(self, algorithm: Optional[str] = None) -> dict:
        """Rotate the agent's cryptographic keys.

        Generates a new keypair, archives the old keys, creates a new agent
        version, and re-signs the config file.

        Args:
            algorithm: Optional rotation target. Omit it or pass "pq2025";
                      Ed25519 and unknown targets are rejected.

        Returns:
            dict with keys: jacs_id, old_version, new_version,
            new_public_key_pem, new_public_key_hash, transition_proof, etc.
        """
        agent = self._require_agent()
        try:
            result_json = agent.rotate_keys(algorithm)
            return json.loads(result_json)
        except Exception as e:
            raise JacsError(f"Key rotation failed: {e}")

    def export_agent(self) -> str:
        """Export the agent document JSON for sharing."""
        agent = self._require_agent()
        try:
            return agent.get_agent_json()
        except Exception as e:
            raise JacsError(f"Failed to export agent: {e}")

    def get_public_key(self) -> str:
        """Return this agent's PEM public key."""
        agent = self._require_agent()
        try:
            return agent.get_public_key_pem()
        except Exception as e:
            raise JacsError(f"Failed to get public key: {e}")

    def share_public_key(self) -> str:
        """Alias for get_public_key() for framework/tool integrations."""
        return self.get_public_key()

    def share_agent(self) -> str:
        """Alias for export_agent() for framework/tool integrations."""
        return self.export_agent()

    def audit(
        self,
        config_path: Optional[str] = None,
        recent_n: Optional[int] = None,
    ) -> dict:
        """Run a read-only security audit."""
        try:
            json_str = _audit(config_path=config_path, recent_n=recent_n)
            return json.loads(json_str)
        except Exception as e:
            raise JacsError(f"Audit failed: {e}")

    # ------------------------------------------------------------------
    # A2A helpers
    # ------------------------------------------------------------------

    def get_a2a(
        self,
        url: Optional[str] = None,
        skills: Optional[List[dict]] = None,
    ) -> "JACSA2AIntegration":
        """Return a :class:`JACSA2AIntegration` wired to this client.

        Args:
            url: Base URL for the agent's A2A endpoint.  Stored on the
                returned integration object as ``default_url`` for
                convenience but not required.
            skills: Optional pre-built skill dicts to attach when
                exporting an agent card.

        Returns:
            A :class:`JACSA2AIntegration` instance backed by this client.
        """
        from .a2a import JACSA2AIntegration

        integration = JACSA2AIntegration(self)
        integration.default_url = url  # type: ignore[attr-defined]
        integration.default_skills = skills  # type: ignore[attr-defined]
        return integration

    def export_agent_card(
        self,
        url: Optional[str] = None,
        skills: Optional[List[dict]] = None,
    ) -> "A2AAgentCard":
        """Export this client's agent as an A2A Agent Card.

        This is a convenience shorthand for::

            a2a = client.get_a2a()
            card = a2a.export_agent_card(agent_data)

        It builds ``agent_data`` from the client's own agent JSON and
        delegates to :meth:`JACSA2AIntegration.export_agent_card`.

        Args:
            url: Base URL for the agent's A2A endpoint.  If provided it
                is injected as ``jacsAgentDomain`` so the card's
                ``supportedInterfaces`` points to a real endpoint instead
                of the placeholder ``agent-<id>.example.com``.
            skills: Optional list of explicit A2A skill dicts.  When
                supplied they are injected as ``skills`` in the agent
                data fed to the card builder.

        Returns:
            An :class:`A2AAgentCard` dataclass.
        """
        from .a2a import JACSA2AIntegration

        agent = self._require_agent()
        try:
            agent_json_str = agent.get_agent_json()
            agent_data = json.loads(agent_json_str)
        except Exception as e:
            raise JacsError(f"Failed to export agent card: {e}")

        if url:
            agent_data["jacsAgentDomain"] = url
        if skills:
            agent_data["skills"] = skills

        integration = JACSA2AIntegration(self)
        return integration.export_agent_card(agent_data)

    # ------------------------------------------------------------------
    # Attestation
    # ------------------------------------------------------------------

    def create_attestation(
        self,
        subject: dict,
        claims: list,
        evidence: Optional[list] = None,
        derivation: Optional[dict] = None,
        policy_context: Optional[dict] = None,
    ) -> SignedDocument:
        """Create a signed attestation document.

        Args:
            subject: Dict with type, id, and digests fields.
            claims: List of claim dicts (name, value, confidence, etc.).
            evidence: Optional list of evidence reference dicts.
            derivation: Optional derivation (transform receipt) dict.
            policy_context: Optional policy context dict.

        Returns:
            SignedDocument containing the signed attestation.
        """
        agent = self._require_agent()
        params: dict = {"subject": subject, "claims": claims}
        if evidence is not None:
            params["evidence"] = evidence
        if derivation is not None:
            params["derivation"] = derivation
        if policy_context is not None:
            params["policyContext"] = policy_context

        try:
            result = self._call_with_password(
                agent.create_attestation, json.dumps(params)
            )
            return _parse_signed_document(result)
        except Exception as e:
            raise JacsError(f"Failed to create attestation: {e}")

    def verify_attestation(
        self,
        attestation_json: str,
        full: bool = False,
    ) -> dict:
        """Verify an attestation document.

        The given document itself is checked. It does not have to be stored by
        this agent, and a stored document with the same id and version is never
        checked in its place.

        Args:
            attestation_json: Raw JSON string of the attestation document. A
                JSON object with only ``jacsId`` and ``jacsVersion`` names an
                attestation that is stored by this agent.
            full: If True, run full verification (evidence + chain).

        Returns:
            Dict with valid, crypto, evidence, chain, errors fields.
            Nested protocol objects preserve their canonical camelCase JSON
            field names (for example ``signatureValid`` and ``hashValid``).
        """
        agent = self._require_agent()
        if not isinstance(attestation_json, str):
            attestation_json = bytes(attestation_json).decode("utf-8")
        json.loads(attestation_json)  # malformed JSON raises in every mode
        try:
            if full:
                result_json = agent.verify_attestation_full(attestation_json)
            else:
                result_json = agent.verify_attestation(attestation_json)
            return normalize_attestation_verification_result(
                json.loads(result_json)
            )
        except Exception as e:
            if self._strict:
                raise VerificationError(f"Attestation verification failed: {e}") from e
            return {"valid": False, "errors": [str(e)]}

    def lift_to_attestation(
        self,
        signed_document: Union[str, SignedDocument],
        claims: list,
    ) -> SignedDocument:
        """Lift a signed document into an attestation.

        Args:
            signed_document: The signed document (raw JSON or SignedDocument).
            claims: List of claim dicts.

        Returns:
            SignedDocument containing the lifted attestation.
        """
        agent = self._require_agent()
        if isinstance(signed_document, SignedDocument):
            doc_str = signed_document.raw_json
        else:
            doc_str = signed_document
        claims_json = json.dumps(claims)
        try:
            result = self._call_with_password(
                agent.lift_to_attestation, doc_str, claims_json
            )
            return _parse_signed_document(result)
        except Exception as e:
            raise JacsError(f"Failed to lift to attestation: {e}")

    def export_attestation_dsse(self, attestation_json: str) -> dict:
        """Export an attestation as a DSSE envelope.

        Args:
            attestation_json: Raw JSON string of the attestation document.

        Returns:
            Dict containing the DSSE envelope (payloadType, payload, signatures).
        """
        agent = self._require_agent()
        try:
            result = self._call_with_password(
                agent.export_attestation_dsse, attestation_json
            )
            return json.loads(result)
        except Exception as e:
            raise JacsError(f"Failed to export DSSE: {e}")

    # ------------------------------------------------------------------
    # A2A helpers
    # ------------------------------------------------------------------

    # ------------------------------------------------------------------
    # Format Conversion (YAML / HTML)
    # ------------------------------------------------------------------

    def to_yaml(self, json_str: str) -> str:
        """Convert a JSON string to YAML.

        Args:
            json_str: A valid JSON string.

        Returns:
            The YAML representation.
        """
        agent = self._require_agent()
        return agent.to_yaml(json_str)

    def from_yaml(self, yaml_str: str) -> str:
        """Convert a YAML string to pretty-printed JSON.

        Args:
            yaml_str: A valid YAML string.

        Returns:
            The JSON representation.
        """
        agent = self._require_agent()
        return agent.from_yaml(yaml_str)

    def to_html(self, json_str: str) -> str:
        """Convert a JSON string to a self-contained HTML document.

        The HTML embeds the exact JSON in a ``<script>`` tag for
        lossless round-trip extraction via :meth:`from_html`.

        Args:
            json_str: A valid JSON string.

        Returns:
            A self-contained HTML string.
        """
        agent = self._require_agent()
        return agent.to_html(json_str)

    def from_html(self, html_str: str) -> str:
        """Extract JSON from an HTML document produced by :meth:`to_html`.

        Args:
            html_str: An HTML string containing embedded JACS JSON.

        Returns:
            The extracted JSON string.
        """
        agent = self._require_agent()
        return agent.from_html(html_str)

    def verify_yaml(self, yaml_str: str) -> bool:
        """Convert YAML to JSON and verify the resulting document.

        This is equivalent to calling :meth:`from_yaml` followed by
        :meth:`verify`, but returns a simple boolean.

        Args:
            yaml_str: A valid YAML string containing a signed JACS document.

        Returns:
            True if the reconstituted JSON document passes verification.
        """
        agent = self._require_agent()
        return agent.verify_yaml(yaml_str)

    # ------------------------------------------------------------------
    # A2A helpers
    # ------------------------------------------------------------------

    def sign_artifact(
        self,
        artifact: dict,
        artifact_type: str,
        parent_signatures: Optional[List[dict]] = None,
    ) -> dict:
        """Sign an A2A artifact with JACS provenance.

        Convenience shorthand for::

            a2a = client.get_a2a()
            a2a.sign_artifact(artifact, artifact_type, parent_signatures)

        Args:
            artifact: The A2A artifact dict to wrap and sign.
            artifact_type: Type label (e.g. ``"artifact"``, ``"result"``).
            parent_signatures: Optional parent signatures for chain of
                custody.

        Returns:
            The signed, JACS-wrapped artifact dict.
        """
        from .a2a import JACSA2AIntegration

        integration = JACSA2AIntegration(self)
        return integration.sign_artifact(artifact, artifact_type, parent_signatures)


__all__ = ["JacsClient"]
