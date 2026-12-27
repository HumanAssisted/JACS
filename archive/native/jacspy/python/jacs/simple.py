"""
JACS Simplified API

A streamlined interface for the most common JACS operations:
- create(): Create a new agent with keys
- load(): Load an existing agent from config
- verify_self(): Verify the loaded agent's integrity
- update_agent(): Update the agent document with new data
- update_document(): Update an existing document with new data
- sign_message(): Sign a text message
- sign_file(): Sign a file with optional embedding
- verify(): Verify any signed document
- create_agreement(): Create a multi-party agreement
- sign_agreement(): Sign an existing agreement
- check_agreement(): Check agreement status
- trust_agent(): Add an agent to the local trust store
- list_trusted_agents(): List all trusted agent IDs
- untrust_agent(): Remove an agent from the trust store
- is_trusted(): Check if an agent is trusted
- get_trusted_agent(): Get a trusted agent's JSON
- audit(): Run a read-only security audit and health checks

Environment Variables:
    JACS_KEY_RESOLUTION: Comma-separated order of key resolution when
                         verifying signatures (e.g. "local,dns").
                         Sources: local (trust store), dns (DNS TXT).
                         Default is "local".

Example:
    import jacs.simple as jacs

    # Create or load an agent
    agent_info = jacs.load("./jacs.config.json")

    # Sign a message
    signed = jacs.sign_message("Hello, World!")
    print(signed.document_id)

    # Verify it
    result = jacs.verify(signed.raw_json)
    print(f"Valid: {result.valid}")

    # Create a multi-party agreement
    agreement = jacs.create_agreement(
        document={"proposal": "Merge codebase"},
        agent_ids=["agent-1", "agent-2"],
        question="Do you approve?"
    )

    # Check agreement status
    status = jacs.check_agreement(agreement)
    print(f"Complete: {status.complete}, Pending: {status.pending}")

"""

import json
import logging
import os
import threading
from typing import Optional, Union, List, Any

# Configure module logger
logger = logging.getLogger("jacs")

# Import types
from .types import (
    AgentInfo,
    Attachment,
    SignedDocument,
    VerificationResult,
    SignerStatus,
    AgreementStatus,
    PublicKeyInfo,
    JacsError,
    ConfigError,
    AgentNotLoadedError,
    SigningError,
    VerificationError,
    TrustError,
    KeyNotFoundError,
    NetworkError,
)
from ._runtime import (
    EphemeralAgentAdapter as _EphemeralAgentAdapter,
)
from ._verification import authenticated_signature_metadata, unsigned_sections

# Import the Rust bindings
try:
    from . import JacsAgent
    from .jacs import trust_agent as _trust_agent
    from .jacs import trust_agent_with_key as _trust_agent_with_key
    from .jacs import list_trusted_agents as _list_trusted_agents
    from .jacs import untrust_agent as _untrust_agent
    from .jacs import is_trusted as _is_trusted
    from .jacs import get_trusted_agent as _get_trusted_agent
    from .jacs import verify_document_standalone as _verify_document_standalone
    from .jacs import verify_agent_dns as _verify_agent_dns
    from .jacs import audit as _audit
    from .jacs import resolve_private_key_password as _resolve_private_key_password_native
except ImportError:
    # Fallback for when running directly
    import jacs as _jacs_module
    JacsAgent = _jacs_module.JacsAgent
    _verify_document_standalone = _jacs_module.verify_document_standalone
    _verify_agent_dns = _jacs_module.verify_agent_dns
    _trust_agent = _jacs_module.trust_agent
    _trust_agent_with_key = _jacs_module.trust_agent_with_key
    _list_trusted_agents = _jacs_module.list_trusted_agents
    _untrust_agent = _jacs_module.untrust_agent
    _is_trusted = _jacs_module.is_trusted
    _get_trusted_agent = _jacs_module.get_trusted_agent
    _audit = _jacs_module.audit
    _resolve_private_key_password_native = _jacs_module.resolve_private_key_password

# Global agent instance for simplified API
_global_agent: Optional[JacsAgent] = None
_agent_info: Optional[AgentInfo] = None
_strict: bool = False
# Cached native SimpleAgent that backs sign_text / verify_text / sign_image /
# verify_image / extract_media_signature (Task 10, PRD §3.1 / §3.2). These
# methods are not available on ``JacsAgent``; simple.py instantiates a
# ``SimpleAgent`` once at create/load/ephemeral time and forwards to it.
_simple_agent = None
# What set_keep_key_unlocked() was last called with, if it was.
_keep_key_unlocked: Optional[bool] = None
# Protects global lifecycle transitions so reset() / load() / create() cannot
# race with set_keep_key_unlocked() or lazy SimpleAgent initialization.
_state_lock = threading.RLock()
_state_generation: int = 0


def _reset_locks_in_child() -> None:
    """Reinitialize module lock after fork() so a forked child never deadlocks."""
    global _state_lock
    _state_lock = threading.RLock()


if hasattr(os, "register_at_fork"):
    os.register_at_fork(after_in_child=_reset_locks_in_child)


def _begin_lifecycle_transition() -> int:
    """Advance and return a new lifecycle generation before an async/blocking load."""
    global _state_generation
    with _state_lock:
        _state_generation += 1
        return _state_generation


def _apply_keep_key_unlocked(agent) -> None:
    """Pass what set_keep_key_unlocked() was called with on to an agent in use."""
    if agent is None:
        return
    with _state_lock:
        keep = _keep_key_unlocked
        if keep is None:
            return
        agent.set_keep_key_unlocked(keep)


def _discard_keys(*agents) -> None:
    """Let agents that are not used any more forget their keys.

    Now, and not only when nothing refers to them any more. Calls that still run
    in other threads keep no key either.
    """
    for agent in agents:
        if agent is not None:
            agent.set_keep_key_unlocked(False)


def _resolve_strict(explicit: Optional[bool]) -> bool:
    """Resolve strict mode: explicit param > JACS_STRICT_MODE env var > False."""
    if explicit is not None:
        return explicit
    return os.environ.get("JACS_STRICT_MODE", "").lower() in ("true", "1")


def is_strict() -> bool:
    """Returns whether the current agent is in strict mode."""
    return _strict


def reset():
    """Clear global agent state. Useful for test isolation.

    After calling reset(), you must call load() or create() again before
    using any signing or verification functions.
    """
    global _global_agent, _agent_info, _strict, _simple_agent, _keep_key_unlocked, _state_generation
    with _state_lock:
        _state_generation += 1
        _discard_keys(_global_agent, _simple_agent)
        if _global_agent is not None:
            try:
                _global_agent.set_private_key_password(None)
            except Exception:
                pass
        _global_agent = None
        _agent_info = None
        _strict = False
        _simple_agent = None
        _keep_key_unlocked = None


def forget_unlocked_key() -> None:
    """Wipe the unlocked private key of the loaded agent from memory at once.

    There is one only after ``set_keep_key_unlocked(True)`` or with
    ``JACS_KEEP_KEY_UNLOCKED=true``. The next signature unlocks the key from the
    password again.
    """
    with _state_lock:
        for agent in (_get_agent(), _simple_agent):
            if agent is not None:
                agent.forget_unlocked_key()


def set_keep_key_unlocked(keep: bool) -> None:
    """Keep the unlocked private key in memory between signatures, or not.

    It is off by default: the key is unlocked for each signature and wiped right
    after it. On, signing is much faster, but whoever can read the memory of the
    process can find the key there at any time. The password is still needed for
    every signature.

    It applies to the loaded agent and to those loaded later, until ``reset()``.
    ``JACS_KEEP_KEY_UNLOCKED=true`` switches it on for all agents of the process;
    any other value of that variable forbids it for all of them.
    """
    global _keep_key_unlocked
    if not isinstance(keep, bool):
        raise TypeError("keep must be a bool")
    with _state_lock:
        agent = _get_agent()
        _keep_key_unlocked = keep
        agent.set_keep_key_unlocked(keep)
        if _simple_agent is not None:
            _simple_agent.set_keep_key_unlocked(keep)


def _get_agent() -> JacsAgent:
    """Get the global agent, raising an error if not loaded."""
    if _global_agent is None:
        raise AgentNotLoadedError(
            "No agent loaded. Call jacs.quickstart(name='my-agent', domain='agent.example.com') for zero-config setup, or jacs.load('path/to/config.json') for a persistent agent."
        )
    return _global_agent


def _adopt_client_state(client, expected_generation: Optional[int] = None) -> AgentInfo:
    """Copy the loaded state from JacsClient into simple.py module globals."""
    global _global_agent, _agent_info, _strict, _simple_agent, _state_generation
    if client._agent_info is None:
        raise AgentNotLoadedError("No agent loaded on this JACS module instance.")

    # Prepare the shared SimpleAgent view outside _state_lock so native calls
    # never release the GIL while _state_lock is held and partial adoption
    # cannot leave two different signing identities published.
    next_agent = client._agent
    next_info = client._agent_info
    next_strict = client._strict
    inner_native = getattr(next_agent, "_native", None)
    if inner_native is not None and hasattr(inner_native, "sign_text_file"):
        next_simple = inner_native
    elif next_agent is not None and hasattr(next_agent, "_shared_simple_agent"):
        cfg = next_info.config_path if next_info.config_path else None
        next_simple = next_agent._shared_simple_agent(cfg, next_strict)
    else:
        next_simple = None

    with _state_lock:
        if expected_generation is not None and _state_generation != expected_generation:
            _discard_keys(next_agent, inner_native, next_simple)
            try:
                next_agent.set_private_key_password(None)
            except Exception:
                pass
            raise JacsError("Operation cancelled: superseded by a newer lifecycle operation")
        if expected_generation is None:
            _state_generation += 1
        if _keep_key_unlocked is not None and next_agent is not None:
            next_agent.set_keep_key_unlocked(_keep_key_unlocked)
        old_agent, old_simple = _global_agent, _simple_agent
        _global_agent = next_agent
        _agent_info = next_info
        _strict = next_strict
        _simple_agent = next_simple
    _discard_keys(old_agent, old_simple)
    return next_info


def _get_simple_agent_with_id() -> tuple[Any, str]:
    """Return ``(simple_agent, fallback_agent_id)`` captured atomically from the
    same module state generation.

    Shares the live native Agent state with ``_global_agent`` so identity,
    generated quickstart passwords, updates, key rotations, and unlocked-key
    retention stay unified.
    """
    global _simple_agent
    with _state_lock:
        info = _agent_info
        fallback_id = info.agent_id if info is not None else ""
        if _simple_agent is not None:
            return _simple_agent, fallback_id
        global_agent = _global_agent
        strict = _strict
        generation = _state_generation

    if info is None or global_agent is None:
        raise AgentNotLoadedError(
            "No agent loaded. Call jacs.create() / jacs.load() / jacs.quickstart() first."
        )

    is_shared = hasattr(global_agent, "_shared_simple_agent")
    if is_shared:
        cfg = info.config_path if info.config_path else None
        agent = global_agent._shared_simple_agent(cfg, strict)
    else:
        cfg = info.config_path
        if not cfg:
            raise AgentNotLoadedError(
                "Cannot access inline text / media methods: no config_path on loaded agent."
            )
        from . import SimpleAgent as _SimpleAgent  # local import to avoid cycles

        agent = _SimpleAgent.load(cfg)

    # Another thread may have called load(), create(), reencrypt_key(), or reset() meanwhile.
    with _state_lock:
        if (
            _state_generation != generation
            or _global_agent is not global_agent
            or _agent_info is not info
        ):
            if not is_shared:
                _discard_keys(agent)
            raise AgentNotLoadedError(
                "Agent state changed while loading inline text / media helper."
            )
        if _simple_agent is not None:
            if not is_shared:
                _discard_keys(agent)
            return _simple_agent, fallback_id
        _simple_agent = agent
        if not is_shared and _keep_key_unlocked is not None:
            agent.set_keep_key_unlocked(_keep_key_unlocked)
        return agent, fallback_id


def _get_simple_agent():
    """Return a cached native SimpleAgent capable of sign_text / verify_text /
    sign_image / verify_image / extract_media_signature / agreement_v2.
    """
    return _get_simple_agent_with_id()[0]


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


def _call_with_agent_password(func, *args, **kwargs):
    return func(*args, **kwargs)


def _parse_signed_document(json_str: str) -> SignedDocument:
    """Parse a JSON string into a SignedDocument."""
    try:
        data = json.loads(json_str)

        # Extract fields from JACS document structure
        doc_id = data.get("id", data.get("jacsId", ""))
        version = data.get("jacsVersion", data.get("version", ""))

        # Get signature info
        sig_info = data.get("jacsSignature", {})
        signature = sig_info.get("signature", "")
        signer_id = sig_info.get("agentId", sig_info.get("agentID", ""))
        signed_at = sig_info.get("date", "")

        # Get hash info
        hash_info = data.get("jacsHash", {})
        content_hash = hash_info.get("hash", "")

        # Get payload - could be jacsDocument or direct content
        payload = data.get("jacsDocument", data.get("payload", data))

        # Get attachments
        attachments = []
        files_data = data.get("jacsFiles", [])
        for f in files_data:
            attachments.append(Attachment(
                filename=f.get("filename", f.get("path", "")),
                mime_type=f.get("mimeType", f.get("mimetype", "application/octet-stream")),
                content_hash=f.get("sha256", ""),
                content=f.get("content", f.get("contents")),
                size_bytes=f.get("size", f.get("sizeBytes", 0)),
            ))

        return SignedDocument(
            document_id=doc_id,
            version=version,
            content_hash=content_hash,
            signature=signature,
            signer_id=signer_id,
            signed_at=signed_at,
            payload=payload,
            attachments=attachments,
            raw_json=json_str,
        )
    except json.JSONDecodeError as e:
        raise JacsError(f"Invalid JSON document: {e}")


def create(
    name: str = "jacs-agent",
    password: Optional[str] = None,
    algorithm: str = "pq2025",
    data_directory: str = "./jacs_data",
    key_directory: str = "./jacs_keys",
    config_path: str = "./jacs.config.json",
    agent_type: str = "ai",
    description: str = "",
    domain: Optional[str] = None,
    default_storage: str = "fs",
    strict: Optional[bool] = None,
) -> AgentInfo:
    """Create a new JACS agent with cryptographic keys (programmatic).

    This is the simplest way to get started with JACS. It creates:
    - A new agent identity (UUID)
    - A cryptographic key pair
    - A configuration file
    - A signed agent document

    Args:
        name: Human-readable name for the agent
        password: Password for encrypting the private key.
                  If not provided, falls back to JACS_PRIVATE_KEY_PASSWORD env var.
        algorithm: Signing algorithm ("pq2025" or "ed25519").
                   "ring-Ed25519" remains accepted as a legacy input alias.
        data_directory: Directory for data storage (default: "./jacs_data")
        key_directory: Directory for keys (default: "./jacs_keys")
        config_path: Where to save the config (default: "./jacs.config.json")
        agent_type: Type of agent ("ai", "human", "hybrid")
        description: Optional description of the agent's purpose
        domain: Optional domain for DNSSEC fingerprint
        default_storage: Storage backend ("fs")

    Returns:
        AgentInfo with the new agent's details

    Raises:
        JacsError: If password is missing or agent creation fails

    Example:
        agent = jacs.create(
            name="My Agent",
            password="MyStr0ng!Pass#2024",
            algorithm="pq2025",
        )
        print(f"Created agent: {agent.agent_id}")
    """
    global _global_agent, _agent_info, _strict, _simple_agent, _state_generation

    next_strict = _resolve_strict(strict)
    generation = _begin_lifecycle_transition()

    data_directory, key_directory = _resolve_create_directories(
        config_path, data_directory, key_directory
    )

    # Resolve password
    resolved_password = _resolve_private_key_password(config_path, password, key_directory)
    if not resolved_password:
        raise ConfigError(
            "Password is required for agent creation. "
            "Either pass it as the 'password' argument or set the "
            "JACS_PRIVATE_KEY_PASSWORD environment variable."
        )

    try:
        # Try using SimpleAgent.create_agent (programmatic, non-interactive)
        from . import SimpleAgent as _SimpleAgent

        agent_instance, info_dict = _SimpleAgent.create_agent(
            name=name,
            password=resolved_password,
            algorithm=algorithm,
            data_directory=data_directory,
            key_directory=key_directory,
            config_path=config_path,
            agent_type=agent_type,
            description=description,
            domain=domain or "",
            default_storage=default_storage,
        )
        _discard_keys(agent_instance)

        # Other threads go on with the agent they have until loaded.
        agent = JacsAgent()
        agent.set_private_key_password(resolved_password)
        agent.load(config_path)
        # Share the live native Agent state so sign_text / verify_text / sign_image
        # / agreement_v2 use the same identity, password, and unlocked-key policy.
        simple_agent = (
            agent._shared_simple_agent(config_path, next_strict)
            if hasattr(agent, "_shared_simple_agent")
            else _SimpleAgent.load(config_path)
        )
        new_info = AgentInfo(
            agent_id=info_dict.get("agent_id", ""),
            version=info_dict.get("version", ""),
            name=info_dict.get("name", name),
            public_key_hash="",
            created_at="",
            algorithm=info_dict.get("algorithm", algorithm),
            config_path=info_dict.get("config_path", config_path),
            public_key_path=info_dict.get("public_key_path", ""),
            private_key_path=info_dict.get("private_key_path"),
            data_directory=info_dict.get("data_directory", data_directory),
            key_directory=info_dict.get("key_directory", key_directory),
            domain=info_dict.get("domain", domain or ""),
            dns_record=info_dict.get("dns_record", ""),
            dns_record_name=info_dict.get("dns_record_name", ""),
            dns_record_value=info_dict.get("dns_record_value", ""),
        )
        with _state_lock:
            if _state_generation != generation:
                _discard_keys(agent, simple_agent)
                try:
                    agent.set_private_key_password(None)
                except Exception:
                    pass
                raise JacsError("Operation cancelled: superseded by a newer lifecycle operation")
            _discard_keys(_global_agent, _simple_agent)
            _global_agent, _simple_agent = agent, simple_agent
            _strict = next_strict
            _agent_info = new_info
            if _keep_key_unlocked is not None:
                agent.set_keep_key_unlocked(_keep_key_unlocked)
                simple_agent.set_keep_key_unlocked(_keep_key_unlocked)

        logger.info("Agent created: id=%s, name=%s", new_info.agent_id, name)
        return new_info

    except ImportError:
        raise JacsError(
            "Agent creation requires the full JACS package. "
            "Please use the CLI: jacs init"
        )
    except Exception as e:
        raise JacsError(f"Failed to create agent: {e}")


def load(config_path: Optional[str] = None, strict: Optional[bool] = None) -> AgentInfo:
    """Load an existing JACS agent from configuration.

    Args:
        config_path: Path to jacs.config.json (default: ./jacs.config.json)
        strict: Enable strict mode. When True, verification failures raise
                exceptions instead of returning VerificationResult(valid=False).
                If None, falls back to JACS_STRICT_MODE env var, then False.

    Returns:
        AgentInfo with the loaded agent's details

    Raises:
        ConfigError: If config file not found or invalid
        JacsError: If agent loading fails

    Example:
        agent = jacs.load("./jacs.config.json", strict=True)
        print(f"Loaded: {agent.name}")
    """
    from .client import JacsClient

    cfg_path = config_path or "./jacs.config.json"
    logger.debug("load() called with config_path=%s", cfg_path)

    generation = _begin_lifecycle_transition()
    try:
        client = JacsClient(config_path=cfg_path, strict=strict)
        info = _adopt_client_state(client, expected_generation=generation)
        logger.info("Agent loaded: id=%s, name=%s", info.agent_id, info.name)
        return info
    except Exception as e:
        logger.error("Failed to load agent: %s", e)
        raise


def quickstart(
    name: str,
    domain: str,
    description: Optional[str] = None,
    algorithm: Optional[str] = None,
    strict: Optional[bool] = None,
    config_path: Optional[str] = None,
):
    """One-line agent creation with persistent keys on disk.

    If a config file already exists, loads the existing agent. Otherwise,
    creates a new agent with keys on disk and a minimal config file.

    If JACS_PRIVATE_KEY_PASSWORD is not set, the native Rust layer
    auto-generates a secure password. Set JACS_SAVE_PASSWORD_FILE=true
    to also persist it to ./jacs_keys/.jacs_password.

    Example:
        import jacs.simple as jacs
        jacs.quickstart(name="my-agent", domain="agent.example.com")
        signed = jacs.sign_message({"hello": "world"})

    Args:
        name: Agent name for first-time quickstart creation.
        domain: Agent domain for DNS/public-key verification workflows.
        description: Optional human-readable agent description.
        algorithm: "pq2025" (default) or "ed25519"
        strict: Enable strict verification mode
        config_path: Path to config file (default: "./jacs.config.json")

    Returns:
        AgentInfo with agent_id, name, algorithm, version. A new agent also has
        dns_record, dns_record_name and dns_record_value, the DNS record to publish
        for the domain; get_setup_instructions() gives it at any later time.
    """
    from .client import JacsClient

    generation = _begin_lifecycle_transition()
    try:
        client = JacsClient.quickstart(
            name=name,
            domain=domain,
            description=description,
            algorithm=algorithm,
            config_path=config_path,
            strict=strict,
        )
        return _adopt_client_state(client, expected_generation=generation)
    except ImportError:
        raise JacsError(
            "Quickstart requires the full JACS native module. "
            "Install with: pip install jacs"
        )
    except Exception as e:
        raise JacsError(f"quickstart failed: {e}")


def verify_self() -> VerificationResult:
    """Verify the currently loaded agent's integrity.

    Checks both the cryptographic signature and content hash
    of the loaded agent document.

    Returns:
        VerificationResult indicating if the agent is valid

    Raises:
        AgentNotLoadedError: If no agent is loaded

    Example:
        result = jacs.verify_self()
        if result.valid:
            print("Agent integrity verified")
        else:
            print(f"Error: {result.error}")
    """
    agent = _get_agent()

    try:
        if agent.verify_agent(None) is not True:
            raise VerificationError(
                "Agent verification did not return literal true"
            )

        return VerificationResult(
            valid=True,
            signer_id=_agent_info.agent_id if _agent_info else "",
            signer_public_key_hash=_agent_info.public_key_hash if _agent_info else "",
            content_hash_valid=True,
            signature_valid=True,
        )
    except Exception as e:
        if _strict:
            raise VerificationError(f"Self-verification failed (strict mode): {e}") from e
        return VerificationResult(
            valid=False,
            errors=[str(e)],
        )


def update_agent(new_agent_data: Union[str, dict]) -> str:
    """Update the agent document with new data and re-sign it.

    This function expects a complete agent document (not partial updates).
    Use export_agent() to get the current document, modify it, then pass it here.
    The function will create a new version, re-sign, and re-hash the document.

    Args:
        new_agent_data: Complete agent document as JSON string or dict

    Returns:
        The updated and re-signed agent document as a JSON string

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If update fails

    Example:
        # Get current agent, modify, and update
        agent_doc = json.loads(jacs.export_agent())
        agent_doc["jacsAgentType"] = "updated-service"
        updated = jacs.update_agent(agent_doc)
        print("Agent updated with new version")
    """
    agent = _get_agent()

    # Convert dict to JSON string if needed
    if isinstance(new_agent_data, dict):
        data_string = json.dumps(new_agent_data)
    else:
        data_string = new_agent_data

    try:
        return _call_with_agent_password(agent.update_agent, data_string)
    except Exception as e:
        raise JacsError(f"Failed to update agent: {e}")


def update_document(
    document_id: str,
    new_document_data: Union[str, dict],
    attachments: Optional[List[str]] = None,
    embed: bool = False,
) -> SignedDocument:
    """Update an existing document with new data and re-sign it.

    Use sign_message() to create a document first, then use this to update it.
    The function will create a new version, re-sign, and re-hash the document.

    Args:
        document_id: The document ID (jacsId) to update
        new_document_data: The updated document as JSON string or dict
        attachments: Optional list of file paths to attach
        embed: If True, embed attachment contents

    Returns:
        SignedDocument with the updated document

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If update fails

    Example:
        # Create a document first
        signed = jacs.sign_message({"status": "pending"})

        # Later, update it
        doc = json.loads(signed.raw_json)
        doc["content"]["status"] = "approved"
        updated = jacs.update_document(signed.document_id, doc)
        print("Document updated with new version")
    """
    agent = _get_agent()

    # Convert dict to JSON string if needed
    if isinstance(new_document_data, dict):
        data_string = json.dumps(new_document_data)
    else:
        data_string = new_document_data

    try:
        result = _call_with_agent_password(
            agent.update_document,
            document_id,
            data_string,
            attachments,
            embed,
        )
        return _parse_signed_document(result)
    except Exception as e:
        raise JacsError(f"Failed to update document: {e}")


def create_agreement(
    document: Union[str, dict, SignedDocument],
    agent_ids: List[str],
    question: Optional[str] = None,
    context: Optional[str] = None,
    field_name: Optional[str] = None,
) -> SignedDocument:
    """Create a multi-party agreement requiring signatures from specified agents.

    This creates an agreement on a document that must be signed by all specified
    agents before it is considered complete. Use this for scenarios requiring
    multi-party approval, such as contract signing or governance decisions.

    Args:
        document: The document to create an agreement on (JSON string, dict, or SignedDocument)
        agent_ids: List of agent IDs required to sign the agreement
        question: Optional question or purpose of the agreement (e.g., "Do you approve this proposal?")
        context: Optional additional context for signers
        field_name: Optional custom field name for the agreement (default: "jacsAgreement")

    Returns:
        SignedDocument containing the agreement document

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If agreement creation fails

    Example:
        # Create an agreement requiring two approvers
        agreement = jacs.create_agreement(
            document={"proposal": "Merge codebases A and B"},
            agent_ids=["agent-1-uuid", "agent-2-uuid"],
            question="Do you approve this merge?",
            context="This will combine repositories A and B"
        )
        print(f"Agreement created: {agreement.document_id}")
        # Send to each agent for signing
    """
    agent = _get_agent()
    logger.debug("create_agreement() called with %d agent_ids", len(agent_ids))

    # Convert to JSON string if needed
    if isinstance(document, SignedDocument):
        doc_str = document.raw_json
    elif isinstance(document, dict):
        doc_str = json.dumps(document)
    else:
        doc_str = document

    try:
        result = _call_with_agent_password(
            agent.create_agreement,
            doc_str,
            agent_ids,
            question,
            context,
            field_name,
        )
        signed_doc = _parse_signed_document(result)
        logger.info("Agreement created: document_id=%s, signers=%s", signed_doc.document_id, agent_ids)
        return signed_doc
    except Exception as e:
        logger.error("Failed to create agreement: %s", e)
        raise JacsError(f"Failed to create agreement: {e}")


def sign_agreement(
    document: Union[str, dict, SignedDocument],
    field_name: Optional[str] = None,
) -> SignedDocument:
    """Sign an existing multi-party agreement as the current agent.

    When an agreement is created, each required signer must call this function
    to add their signature. The agreement is complete when all signers have signed.

    Args:
        document: The agreement document to sign (JSON string, dict, or SignedDocument)
        field_name: Optional custom field name for the agreement (default: "jacsAgreement")

    Returns:
        SignedDocument with this agent's signature added

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If signing fails (e.g., agent not in required signers list)

    Example:
        # Receive agreement from coordinator
        agreement_json = receive_agreement_from_coordinator()

        # Sign it
        signed = jacs.sign_agreement(agreement_json)

        # Send back to coordinator or pass to next signer
        send_to_coordinator(signed.raw_json)
    """
    agent = _get_agent()

    # Convert to JSON string if needed
    if isinstance(document, SignedDocument):
        doc_str = document.raw_json
    elif isinstance(document, dict):
        doc_str = json.dumps(document)
    else:
        doc_str = document

    try:
        result = _call_with_agent_password(agent.sign_agreement, doc_str, field_name)
        return _parse_signed_document(result)
    except Exception as e:
        raise JacsError(f"Failed to sign agreement: {e}")


def check_agreement(
    document: Union[str, dict, SignedDocument],
    field_name: Optional[str] = None,
) -> AgreementStatus:
    """Check the status of a multi-party agreement.

    Use this to determine which agents have signed and whether the agreement
    is complete (all required signatures collected).

    Args:
        document: The agreement document to check (JSON string, dict, or SignedDocument)
        field_name: Optional custom field name for the agreement (default: "jacsAgreement")

    Returns:
        AgreementStatus with completion status and signer details

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If checking fails (e.g., document has no agreement field)

    Example:
        status = jacs.check_agreement(agreement_doc)
        if status.complete:
            print("All parties have signed!")
            process_completed_agreement(agreement_doc)
        else:
            print(f"Waiting for signatures from: {status.pending}")
            for signer in status.signers:
                if signer.signed:
                    print(f"  {signer.agent_id}: signed at {signer.signed_at}")
                else:
                    print(f"  {signer.agent_id}: pending")
    """
    agent = _get_agent()

    # Convert to JSON string if needed
    if isinstance(document, SignedDocument):
        doc_str = document.raw_json
    elif isinstance(document, dict):
        doc_str = json.dumps(document)
    else:
        doc_str = document

    try:
        result_json = agent.check_agreement(doc_str, field_name)
        result_data = json.loads(result_json)

        if not isinstance(result_data, dict):
            raise ValueError("agreement status result must be a JSON object")
        return AgreementStatus.from_dict(result_data)
    except json.JSONDecodeError as e:
        raise JacsError(f"Invalid agreement status response: {e}")
    except Exception as e:
        raise JacsError(f"Failed to check agreement: {e}")


class AgreementV2Role:
    """Named roles accepted by :func:`sign_agreement_v2`.

    The agreement v2 helpers still accept the raw lowercase strings; these
    constants document and standardize the allowed values so callers do not
    have to hardcode magic strings.
    """

    SIGNER = "signer"
    WITNESS = "witness"
    NOTARY = "notary"


def _v2_doc_to_str(document):
    """Normalize a document arg (JSON string, dict, or SignedDocument) to a JSON string."""
    if isinstance(document, SignedDocument):
        return document.raw_json
    if isinstance(document, dict):
        return json.dumps(document)
    return document


def create_agreement_v2(agreement_input: Union[str, dict]) -> str:
    """Create a standalone Agreement v2 document and return its signed JSON.

    Mirrors Node's module-level ``createAgreementV2``. The agent must be loaded
    (``quickstart`` / ``create`` / ``load``) before calling.

    Args:
        agreement_input: A ``CreateAgreementV2`` payload as a dict or JSON string.

    Returns:
        The signed agreement document as a JSON string.
    """
    agent = _get_simple_agent()
    try:
        return agent.create_agreement_v2(agreement_input)
    except Exception as e:
        raise JacsError(f"Failed to create agreement v2: {e}")


def apply_agreement_v2(document: Union[str, dict, SignedDocument], mutation: Union[str, dict]) -> str:
    """Apply an Agreement v2 mutation and return the successor document JSON."""
    agent = _get_simple_agent()
    try:
        return agent.apply_agreement_v2(_v2_doc_to_str(document), mutation)
    except Exception as e:
        raise JacsError(f"Failed to apply agreement v2 mutation: {e}")


def sign_agreement_v2(document: Union[str, dict, SignedDocument], role: str = AgreementV2Role.SIGNER) -> str:
    """Add this agent's ``signer``, ``witness``, or ``notary`` agreement signature."""
    agent = _get_simple_agent()
    try:
        return agent.sign_agreement_v2(_v2_doc_to_str(document), role)
    except Exception as e:
        raise JacsError(f"Failed to sign agreement v2: {e}")


def verify_agreement_v2(document: Union[str, dict, SignedDocument]) -> dict:
    """Inspect legacy Agreement v2 mathematics without authorizing its policy.

    Returns a dict whose ``mathematicalChecksValid`` reports mathematical and
    structural checks only. ``valid`` and ``policyAccepted`` remain false:
    v2 party proofs do not authenticate role, quorum, lineage, or notary authority.
    """
    agent = _get_simple_agent()
    try:
        return agent.verify_agreement_v2(_v2_doc_to_str(document))
    except Exception as e:
        raise JacsError(f"Failed to verify agreement v2: {e}")


def detect_agreement_v2_branch_conflict(
    base: Union[str, dict, SignedDocument],
    left: Union[str, dict, SignedDocument],
    right: Union[str, dict, SignedDocument],
) -> dict:
    """Analyze whether two successor versions are transcript-only mergeable."""
    agent = _get_simple_agent()
    try:
        return agent.detect_agreement_v2_branch_conflict(
            _v2_doc_to_str(base), _v2_doc_to_str(left), _v2_doc_to_str(right)
        )
    except Exception as e:
        raise JacsError(f"Failed to analyze agreement v2 branches: {e}")


def merge_agreement_v2_transcript_branches(
    base: Union[str, dict, SignedDocument],
    left: Union[str, dict, SignedDocument],
    right: Union[str, dict, SignedDocument],
) -> str:
    """Auto-merge two transcript-only branches and return the merged document JSON."""
    agent = _get_simple_agent()
    try:
        return agent.merge_agreement_v2_transcript_branches(
            _v2_doc_to_str(base), _v2_doc_to_str(left), _v2_doc_to_str(right)
        )
    except Exception as e:
        raise JacsError(f"Failed to merge agreement v2 transcript branches: {e}")


def resolve_agreement_v2_branch_conflict(
    base: Union[str, dict, SignedDocument],
    previous: Union[str, dict, SignedDocument],
    side: Union[str, dict, SignedDocument],
    mutation: Union[str, dict],
) -> str:
    """Resolve a conflicting branch by applying an explicit resolution mutation."""
    agent = _get_simple_agent()
    try:
        return agent.resolve_agreement_v2_branch_conflict(
            _v2_doc_to_str(base), _v2_doc_to_str(previous), _v2_doc_to_str(side), mutation
        )
    except Exception as e:
        raise JacsError(f"Failed to resolve agreement v2 branch conflict: {e}")


def sign_message(data: Any) -> SignedDocument:
    """Sign arbitrary data as a JACS message.

    Creates a cryptographically signed JACS document containing
    the data. The signature proves the data came from this agent
    and hasn't been modified.

    Args:
        data: The data to sign (dict, list, str, or any JSON-serializable value)

    Returns:
        SignedDocument containing the signed data

    Raises:
        AgentNotLoadedError: If no agent is loaded
        SigningError: If signing fails

    Example:
        # Sign a dict
        signed = jacs.sign_message({"action": "approve", "amount": 100})

        # Sign a string
        signed = jacs.sign_message("Hello, World!")

        print(signed.document_id)
        print(signed.raw)  # Send this to verify
    """
    agent = _get_agent()
    logger.debug("sign_message() called with data type=%s", type(data).__name__)

    try:
        # Preserve the long-standing sign_message type label for compatibility.
        doc_json = json.dumps({
            "jacsDocument": {
                "type": "message",
                "content": data,
            }
        })

        # Sign using the agent's create_document method
        result = _call_with_agent_password(
            agent.create_document,
            document_string=doc_json,
            custom_schema=None,
            outputfilename=None,
            no_save=True,  # Don't save to disk
            attachments=None,
            embed=None,
        )

        signed_doc = _parse_signed_document(result)
        logger.info("Message signed: document_id=%s", signed_doc.document_id)
        return signed_doc

    except Exception as e:
        logger.error("Failed to sign message: %s", e)
        raise SigningError(f"Failed to sign message: {e}")


def sign_file(
    file_path: str,
    embed: bool = False,
    mime_type: Optional[str] = None,
) -> SignedDocument:
    """Sign a file with optional embedding.

    Creates a signed document that attests to the file's contents.
    The signature covers a hash of the file, proving the file
    hasn't been modified since signing.

    Args:
        file_path: Path to the file to sign
        embed: If True, embed the file content in the document
        mime_type: Override auto-detected MIME type

    Returns:
        SignedDocument with file attachment

    Raises:
        AgentNotLoadedError: If no agent is loaded
        SigningError: If signing fails
        FileNotFoundError: If file doesn't exist

    Example:
        signed = jacs.sign_file("contract.pdf", embed=True)
        print(f"Signed {signed.attachments[0].filename}")
    """
    agent = _get_agent()

    if not os.path.isfile(file_path):
        raise SigningError(f"File not found: {file_path}")

    try:
        # Create a minimal document that references the file
        doc_json = json.dumps({
            "jacsDocument": {
                "type": "file",
                "filename": os.path.basename(file_path),
            }
        })

        # Sign with attachment
        result = _call_with_agent_password(
            agent.create_document,
            document_string=doc_json,
            custom_schema=None,
            outputfilename=None,
            no_save=True,
            attachments=file_path,
            embed=embed,
        )

        return _parse_signed_document(result)

    except Exception as e:
        raise SigningError(f"Failed to sign file: {e}")


def verify_standalone(
    document: Union[str, dict],
    key_resolution: str = "local",
    data_directory: Optional[str] = None,
    key_directory: Optional[str] = None,
) -> VerificationResult:
    """Verify a signed JACS document without loading an agent.

    Does not use the global agent; uses caller-supplied key resolution
    and directories. Use this for one-off verification when you have
    a signed document string and key directories.

    Args:
        document: Signed JACS document (JSON string or dict)
        key_resolution: Key resolution order (default "local")
        data_directory: Optional path for data/trust store
        key_directory: Optional path for public keys

    Returns:
        VerificationResult with valid and signer_id

    Example:
        result = jacs.verify_standalone(signed_json, key_resolution="local", key_directory="./keys")
        if result.valid:
            print(f"Signed by: {result.signer_id}")
    """
    doc_str = json.dumps(document) if isinstance(document, dict) else document
    try:
        d = _verify_document_standalone(
            doc_str,
            key_resolution=key_resolution,
            data_directory=data_directory,
            key_directory=key_directory,
        )
        # Native returns dict with valid, signer_id
        valid = d.get("valid") is True
        return VerificationResult(
            valid=valid,
            identity_binding_status=(
                "locally_enrolled" if valid and d.get("identity_binding_status") == "locally_enrolled"
                else "unavailable"
            ),
            signer_id=str(d.get("signer_id", "")) if valid else "",
            unsigned_sections=list(d.get("unsigned_sections") or []),
        )
    except Exception as e:
        return VerificationResult(valid=False, errors=[str(e)])


def verify(document: Union[str, dict, SignedDocument]) -> VerificationResult:
    """Verify any signed JACS document.

    This is the universal verification function. It works with:
    - JSON strings
    - Dictionaries
    - SignedDocument objects

    Args:
        document: The signed document to verify

    Returns:
        VerificationResult with verification status

    Example:
        result = jacs.verify(signed_json)
        if result.valid:
            print(f"Signed by: {result.signer_id}")
        else:
            print(f"Invalid: {result.error}")
    """
    agent = _get_agent()
    logger.debug("verify() called with document type=%s", type(document).__name__)

    # Convert to JSON string if needed
    if isinstance(document, SignedDocument):
        doc_str = document.raw_json
    elif isinstance(document, dict):
        doc_str = json.dumps(document)
    else:
        doc_str = document

    # Pre-check: if input doesn't look like JSON, give helpful error
    trimmed = doc_str.strip() if isinstance(doc_str, str) else ""
    if trimmed and not trimmed.startswith("{") and not trimmed.startswith("["):
        return VerificationResult(
            valid=False,
            errors=[
                f"Input does not appear to be a JSON document. "
                f"If you have a document ID (e.g., 'uuid:version'), "
                f"use verify_by_id() instead. Received: '{trimmed[:60]}'"
            ],
        )

    try:
        # Verify the document
        is_valid = agent.verify_document(doc_str)

        # Parse to get signer info
        doc_data = json.loads(doc_str)
        signer_id, signer_public_key_hash, timestamp = (
            authenticated_signature_metadata(
                doc_data,
                verified=is_valid is True,
            )
        )

        logger.info("Document verified: valid=%s, signer=%s", is_valid, signer_id)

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
        logger.warning("Verification failed: %s", e)
        if _strict:
            raise VerificationError(f"Verification failed (strict mode): {e}") from e
        return VerificationResult(
            valid=False,
            errors=[str(e)],
        )


def verify_by_id(document_id: str) -> VerificationResult:
    """Verify a signed document by its storage ID.

    This is a convenience function when you have a document ID (e.g., "uuid:version")
    rather than the full JSON document string.

    Args:
        document_id: Document ID in "uuid:version" format

    Returns:
        VerificationResult with verification status

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If the document is not found or verification fails

    Example:
        result = jacs.verify_by_id("550e8400-e29b-41d4:1")
        if result.valid:
            print(f"Document verified, signed by: {result.signer_id}")
    """
    agent = _get_agent()
    logger.debug("verify_by_id() called with document_id=%s", document_id)

    # Pre-check format
    if ":" not in document_id:
        raise JacsError(
            f"Document ID must be in 'uuid:version' format, got '{document_id}'. "
            "Use verify() with the full JSON document string instead."
        )

    try:
        # Read it once, so that the result is about the document that was verified.
        doc_json = agent.get_document_by_id(document_id)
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
        logger.warning("verify_by_id failed: %s", e)
        if _strict:
            raise VerificationError(f"Verification failed (strict mode): {e}") from e
        return VerificationResult(
            valid=False,
            errors=[str(e)],
        )


def reencrypt_key(old_password: str, new_password: str) -> None:
    """Re-encrypt the agent's private key with a new password.

    This decrypts the private key with the old password, validates the new
    password meets requirements, and re-encrypts with the new password.

    Args:
        old_password: The current password protecting the private key
        new_password: The new password (must meet password requirements)

    Raises:
        AgentNotLoadedError: If no agent is loaded
        JacsError: If re-encryption fails (wrong old password, weak new password, etc.)

    Example:
        jacs.load("./jacs.config.json")
        jacs.reencrypt_key("OldP@ss123!", "NewStr0ng!Pass#2025")
        print("Key re-encrypted successfully")
    """
    global _simple_agent, _state_generation
    logger.debug("reencrypt_key() called")

    try:
        agent = _get_agent()
        agent.reencrypt_key(old_password, new_password)
        with _state_lock:
            _state_generation += 1
            if not hasattr(agent, "_shared_simple_agent"):
                _discard_keys(_simple_agent)
                _simple_agent = None
        logger.info("Private key re-encrypted successfully")
    except Exception as e:
        raise JacsError(f"Failed to re-encrypt key: {e}")


# =============================================================================
# Format Conversion (YAML / HTML)
# =============================================================================


def to_yaml(json_str: str) -> str:
    """Convert a JSON string to YAML.

    Args:
        json_str: A valid JSON string.

    Returns:
        The YAML representation.

    Raises:
        AgentNotLoadedError: If no agent is loaded.
        JacsError: If the JSON input is invalid.

    Example:
        yaml = jacs.to_yaml(signed.raw_json)
    """
    agent = _get_agent()
    return agent.to_yaml(json_str)


def from_yaml(yaml_str: str) -> str:
    """Convert a YAML string to pretty-printed JSON.

    Args:
        yaml_str: A valid YAML string.

    Returns:
        The JSON representation.

    Raises:
        AgentNotLoadedError: If no agent is loaded.
        JacsError: If the YAML input is invalid.

    Example:
        json_str = jacs.from_yaml(yaml_string)
    """
    agent = _get_agent()
    return agent.from_yaml(yaml_str)


def to_html(json_str: str) -> str:
    """Convert a JSON string to a self-contained HTML document.

    The HTML embeds the exact JSON for lossless round-trip via ``from_html()``.

    Args:
        json_str: A valid JSON string.

    Returns:
        A self-contained HTML string.

    Raises:
        AgentNotLoadedError: If no agent is loaded.
        JacsError: If the JSON input is invalid.

    Example:
        html = jacs.to_html(signed.raw_json)
    """
    agent = _get_agent()
    return agent.to_html(json_str)


def from_html(html_str: str) -> str:
    """Extract JSON from an HTML document produced by ``to_html()``.

    Args:
        html_str: An HTML string containing embedded JACS JSON.

    Returns:
        The extracted JSON string.

    Raises:
        AgentNotLoadedError: If no agent is loaded.
        JacsError: If the HTML does not contain embedded JACS JSON.

    Example:
        json_str = jacs.from_html(html_string)
    """
    agent = _get_agent()
    return agent.from_html(html_str)


def verify_yaml(yaml_str: str) -> bool:
    """Convert YAML to JSON and verify the resulting document.

    Equivalent to calling ``from_yaml()`` followed by ``verify()``,
    but returns a simple boolean.

    Args:
        yaml_str: A valid YAML string containing a signed JACS document.

    Returns:
        True if the reconstituted JSON document passes verification.

    Raises:
        AgentNotLoadedError: If no agent is loaded.

    Example:
        is_valid = jacs.verify_yaml(yaml_string)
    """
    agent = _get_agent()
    return agent.verify_yaml(yaml_str)


def get_public_key() -> str:
    """Get the loaded agent's public key in PEM format.

    Returns PEM-armored output for supported public keys.
    For algorithms with binary keys (Ed25519, pq2025), returns PEM-armored output.

    Returns:
        The public key as a PEM-encoded string

    Raises:
        AgentNotLoadedError: If no agent is loaded

    Example:
        pem = jacs.get_public_key()
        print(pem)  # Share this with others for verification
    """
    global _agent_info

    if _agent_info is None or _global_agent is None:
        raise AgentNotLoadedError("No agent loaded")

    try:
        return _global_agent.get_public_key_pem()
    except AttributeError as e:
        raise JacsError(f"Native public key export unavailable: {e}")
    except Exception as e:
        raise JacsError(f"Failed to get public key: {e}")


def export_agent() -> str:
    """Export the agent document for sharing.

    Returns the complete agent JSON document that can be shared
    with other parties for trust establishment.

    Returns:
        The agent JSON document as a string

    Raises:
        AgentNotLoadedError: If no agent is loaded

    Example:
        agent_json = jacs.export_agent()
        # Send to another party for them to call trust_agent()
    """
    agent = _get_agent()

    try:
        return agent.get_agent_json()
    except Exception as e:
        raise JacsError(f"Failed to export agent: {e}")


def get_dns_record(domain: str, ttl: int = 3600) -> str:
    """Return the DNS TXT record line for the loaded agent (for DNS-based discovery).

    Format: _v1.agent.jacs.{domain}. TTL IN TXT "v=jacs; jacs_agent_id=...; ..."

    This is a whole zone-file line. The form of a DNS provider wants the name and
    the value separately: get_setup_instructions() returns them as ``dns_owner``
    and ``dns_record_value``.

    Args:
        domain: The DNS name (e.g. "example.com"), without scheme, port or path
        ttl: TTL in seconds (default 3600)

    Returns:
        The full DNS record line
    """
    return get_setup_instructions(domain, ttl)["dns_record_bind"]


def get_well_known_json() -> dict:
    """Return the public key document to serve at /.well-known/jacs-pubkey.json.

    It describes the current version of the loaded agent. Serve a new copy after
    every change of the agent, for example a key rotation.

    Keys: publicKey (PEM), publicKeyHash, algorithm (the signing algorithm),
    agentId, agentVersion, timestamp.
    """
    agent = _get_agent()
    try:
        return json.loads(agent.get_well_known_json())
    except Exception as e:
        raise JacsError(f"Failed to get the public key document: {e}") from e


def get_agent_info() -> Optional[AgentInfo]:
    """Get information about the currently loaded agent.

    Returns:
        AgentInfo if an agent is loaded, None otherwise
    """
    return _agent_info


def is_loaded() -> bool:
    """Check if an agent is currently loaded.

    Returns:
        True if an agent is loaded, False otherwise
    """
    return _global_agent is not None


def debug_info() -> dict:
    """Return JACS diagnostic info (version, config, agent status).

    Returns a dict with keys like jacs_version, os, arch, agent_loaded,
    data_directory, key_directory, etc. If an agent is loaded, includes
    agent_id and agent_version.

    Returns:
        dict with diagnostic information
    """
    if _global_agent is not None:
        try:
            return json.loads(_global_agent.diagnostics())
        except Exception:
            pass
    return {"jacs_version": "unknown", "agent_loaded": False}


def trust_agent(agent_json: str) -> str:
    """Add an agent to the local trust store.

    Args:
        agent_json: The full agent JSON document string

    Returns:
        The trusted agent's ID

    Raises:
        TrustError: If the agent document is invalid

    Example:
        agent_id = jacs.trust_agent(remote_agent_json)
        print(f"Trusted: {agent_id}")
    """
    try:
        return _trust_agent(agent_json)
    except Exception as e:
        raise TrustError(f"Failed to trust agent: {e}")


def trust_agent_with_key(agent_json: str, public_key_pem: str) -> str:
    """Trust an agent using an explicit PEM public key for first-contact verification.

    Args:
        agent_json: The full agent JSON document string.
        public_key_pem: PEM public key used to verify the self-signature.

    Returns:
        The trusted agent ID.
    """
    if not public_key_pem or not public_key_pem.strip():
        raise TrustError("public_key_pem cannot be empty")
    try:
        return _trust_agent_with_key(agent_json, public_key_pem)
    except Exception as e:
        raise TrustError(f"Failed to trust agent with explicit key: {e}")


def list_trusted_agents() -> List[str]:
    """List all trusted agent IDs in the local trust store.

    Returns:
        List of agent UUID strings

    Example:
        for agent_id in jacs.list_trusted_agents():
            print(agent_id)
    """
    try:
        return _list_trusted_agents()
    except Exception as e:
        raise TrustError(f"Failed to list trusted agents: {e}")


def untrust_agent(agent_id: str) -> None:
    """Remove an agent from the local trust store.

    Args:
        agent_id: The UUID of the agent to remove

    Raises:
        TrustError: If the agent is not in the trust store

    Example:
        jacs.untrust_agent("550e8400-e29b-41d4-a716-446655440000")
    """
    try:
        _untrust_agent(agent_id)
    except Exception as e:
        raise TrustError(f"Failed to untrust agent: {e}")


def is_trusted(agent_id: str) -> bool:
    """Check if an agent is in the local trust store.

    Args:
        agent_id: The UUID of the agent to check

    Returns:
        True if the agent is trusted

    Example:
        if jacs.is_trusted(sender_id):
            print("Agent is trusted")
    """
    return _is_trusted(agent_id)


def get_trusted_agent(agent_id: str) -> str:
    """Get a trusted agent's full JSON document from the trust store.

    Args:
        agent_id: The UUID of the agent to retrieve

    Returns:
        The agent's JSON document as a string

    Raises:
        TrustError: If the agent is not in the trust store

    Example:
        agent_json = jacs.get_trusted_agent(agent_id)
        agent_data = json.loads(agent_json)
    """
    try:
        return _get_trusted_agent(agent_id)
    except Exception as e:
        raise TrustError(f"Failed to get trusted agent: {e}")


def audit(
    config_path: Optional[str] = None,
    recent_n: Optional[int] = None,
) -> dict:
    """Run a read-only security audit and health checks.

    Returns a dict with risks, health_checks, summary, and related fields.
    Does not modify state. When invoked from CLI, a human-readable report
    can be printed; use this function to get the structured result.

    Args:
        config_path: Optional path to jacs config file.
        recent_n: Optional number of recent documents to re-verify.

    Returns:
        Dict with keys including "risks", "health_checks", "summary", "overall_status".

    Example:
        result = jacs.audit()
        print(f"Risks: {len(result['risks'])}, Status: {result['overall_status']}")
    """
    try:
        json_str = _audit(config_path=config_path, recent_n=recent_n)
        return json.loads(json_str)
    except Exception as e:
        raise JacsError(f"Audit failed: {e}") from e


def verify_dns(
    agent_document: Union[str, dict],
    domain: str,
) -> VerificationResult:
    """Verify an agent's identity via DNS TXT record lookup.

    Checks that the agent's public key hash published in a DNS TXT record
    at _v1.agent.jacs.{domain} matches the key in the agent document.

    Args:
        agent_document: The agent document to verify (JSON string or dict).
        domain: The domain to look up (e.g. "example.com").

    Returns:
        VerificationResult with valid=True if DNS record matches.
    """
    doc_str = json.dumps(agent_document) if isinstance(agent_document, dict) else agent_document
    try:
        d = _verify_agent_dns(doc_str, domain)
        verified = d.get("verified") is True
        return VerificationResult(
            valid=verified,
            signer_id=str(d.get("agent_id", "")) if verified else "",
            errors=[d["message"]] if not verified and d.get("message") else [],
        )
    except Exception as e:
        return VerificationResult(valid=False, errors=[str(e)])


def get_setup_instructions(domain: str, ttl: int = 3600) -> dict:
    """Get comprehensive setup instructions for DNS and DNSSEC.

    Returns structured data with provider-specific commands for AWS Route53,
    Cloudflare, Azure DNS, Google Cloud DNS, and plain BIND format. Also includes
    DNSSEC guidance, well-known JSON payload, and a human-readable summary.

    Args:
        domain: The DNS name to publish the TXT record under (e.g. "example.com"),
            without scheme, port or path.
        ttl: TTL in seconds for the DNS record (default: 3600).

    Returns:
        Dict with keys: dns_record_bind, dns_record_value, dns_owner,
        provider_commands, dnssec_instructions, tld_requirement, well_known_json,
        summary.

    Example:
        instructions = jacs.get_setup_instructions("example.com")
        print(instructions["summary"])
        print(instructions["provider_commands"]["route53"])
    """
    agent = _get_agent()
    try:
        json_str = agent.get_setup_instructions(domain, ttl)
        return json.loads(json_str)
    except Exception as e:
        raise JacsError(f"Failed to get setup instructions: {e}") from e


# ---------------------------------------------------------------------------
# Inline text + media helpers (Task 10 — PRD §3.1 / §3.2).
# ---------------------------------------------------------------------------


def sign_text(file_path: str, *, no_backup: bool = False):
    """Sign a text/markdown file in place with an inline JACS signature block.

    Wraps :meth:`jacs.client.JacsClient.sign_text` against the module-global
    agent.
    """
    from .types import SignTextResult

    sa, fallback_agent_id = _get_simple_agent_with_id()
    outcome = sa.sign_text(file_path, no_backup=no_backup)
    return SignTextResult(
        file_path=outcome.get("path", file_path),
        signer_id=outcome.get("signer_id") or fallback_agent_id,
        backup_path=outcome.get("backup_path"),
    )


def verify_text(file_path: str, *, strict: bool = False, key_dir: Optional[str] = None):
    """Verify inline JACS signatures in a text/markdown file (PRD §4.1, C1).

    Check ``valid`` on the result, and who signed, not only ``status``.
    """
    from .types import VerifyTextResult, SignatureEntry

    sa = _get_simple_agent()
    result = sa.verify_text(file_path, strict=strict, key_dir=key_dir)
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


def sign_image(
    input_path: str,
    output_path: str,
    *,
    robust: bool = False,
    format: Optional[str] = None,
    refuse_overwrite: bool = False,
):
    """Sign a PNG / JPEG / WebP image by embedding a JACS signature (PRD §4.2)."""
    from .types import SignImageResult

    sa, fallback_agent_id = _get_simple_agent_with_id()
    outcome = sa.sign_image(
        input_path,
        output_path,
        robust=robust,
        format=format,
        refuse_overwrite=refuse_overwrite,
    )
    return SignImageResult(
        out_path=outcome.get("out_path", output_path),
        signer_id=outcome.get("signer_id") or fallback_agent_id,
        format=outcome.get("format", ""),
        robust=outcome.get("robust", robust),
        unsigned_display_data=outcome.get("unsigned_display_data") or [],
    )


def verify_image(
    file_path: str,
    *,
    strict: bool = False,
    key_dir: Optional[str] = None,
    robust: bool = False,
):
    """Verify an embedded JACS signature in an image (PRD §4.2, C1).

    ``strict`` raises for a file without a signature, and does not accept data
    that a robust signature does not cover. See
    :class:`jacs.types.VerifyImageResult`.
    """
    from .types import VerifyImageResult

    sa = _get_simple_agent()
    result = sa.verify_image(file_path, strict=strict, key_dir=key_dir, robust=robust)
    return VerifyImageResult(
        status=result.get("status", "malformed"),
        signer_id=result.get("signer_id"),
        format=result.get("format"),
        unsigned_display_data=result.get("unsigned_display_data") or [],
        missing_display_data=result.get("missing_display_data") or [],
    )


def extract_media_signature(file_path: str, *, raw_payload: bool = False) -> Optional[str]:
    """Extract the JACS signature payload embedded in a signed image (PRD §3.2)."""
    sa = _get_simple_agent()
    return sa.extract_media_signature(file_path, raw_payload=raw_payload)


__all__ = [
    # Core operations
    "quickstart",
    "create",
    "load",
    "verify_self",
    "update_agent",
    "update_document",
    "sign_message",
    "sign_file",
    "sign_text",
    "verify_text",
    "sign_image",
    "verify_image",
    "extract_media_signature",
    "verify",
    "verify_by_id",
    "reencrypt_key",
    # Agreement functions
    "create_agreement",
    "sign_agreement",
    "check_agreement",
    # Agreement v2 functions
    "AgreementV2Role",
    "create_agreement_v2",
    "apply_agreement_v2",
    "sign_agreement_v2",
    "verify_agreement_v2",
    "detect_agreement_v2_branch_conflict",
    "merge_agreement_v2_transcript_branches",
    "resolve_agreement_v2_branch_conflict",
    # Standalone verification
    "verify_standalone",
    "verify_dns",
    # Utility functions
    "get_public_key",
    "export_agent",
    "get_dns_record",
    "get_well_known_json",
    "get_agent_info",
    "is_loaded",
    # Trust store
    "trust_agent",
    "trust_agent_with_key",
    "list_trusted_agents",
    "untrust_agent",
    "is_trusted",
    "get_trusted_agent",
    # Diagnostics
    "debug_info",
    # Strict mode
    "is_strict",
    "forget_unlocked_key",
    "set_keep_key_unlocked",
    # Test utilities
    "reset",
    # Setup
    "get_setup_instructions",
    # Types (re-exported for convenience)
    "AgentInfo",
    "Attachment",
    "SignedDocument",
    "VerificationResult",
    "SignerStatus",
    "AgreementStatus",
    "PublicKeyInfo",
    # Errors
    "JacsError",
    "ConfigError",
    "AgentNotLoadedError",
    "SigningError",
    "VerificationError",
    "TrustError",
    "KeyNotFoundError",
    "NetworkError",
]
