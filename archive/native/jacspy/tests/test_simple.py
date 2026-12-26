"""
Tests for the simplified JACS Python API.

These tests require a valid jacs.config.json in the test directory
or the JACS_CONFIG_PATH environment variable set.
"""

import json
import os
import pytest
import tempfile
from pathlib import Path

# Skip all tests if jacs module is not available
pytest.importorskip("jacs")

from jacs import simple
from conftest import TEST_ALGORITHM_INTERNAL
from jacs.types import (
    AgentInfo,
    SignedDocument,
    VerificationResult,
    SignerStatus,
    AgreementStatus,
    JacsError,
    AgentNotLoadedError,
)

HEALTH_STATUSES = {"Healthy", "Degraded", "Unhealthy", "Unavailable"}
RISK_SEVERITIES = {"low", "medium", "high"}
RISK_CATEGORIES = {
    "config",
    "secrets",
    "trust",
    "storage",
    "verification",
    "quarantine",
    "directories",
}


def assert_audit_result(result: dict) -> None:
    assert isinstance(result, dict)
    assert result["overall_status"] in HEALTH_STATUSES
    assert isinstance(result["summary"], str)
    assert result["summary"].strip()
    assert "risk(s)" in result["summary"] or "risks: 0" in result["summary"]
    assert isinstance(result["checked_at"], int)

    assert isinstance(result["risks"], list)
    assert isinstance(result["health_checks"], list)
    assert result["health_checks"]

    first_health = result["health_checks"][0]
    assert isinstance(first_health, dict)
    assert first_health["name"]
    assert first_health["status"] in HEALTH_STATUSES
    assert first_health["message"]

    if result["risks"]:
        first_risk = result["risks"][0]
        assert isinstance(first_risk, dict)
        assert first_risk["category"] in RISK_CATEGORIES
        assert first_risk["severity"] in RISK_SEVERITIES
        assert first_risk["message"]


def _pem_to_raw_key_bytes(public_key_pem: str, expected_hash: str) -> bytes:
    """Convert a public key string to the raw bytes that match the signing-time hash.

    For Ed25519/pq2025: the PEM wraps binary data; we decode the base64 body.
    """
    import base64 as b64mod
    import hashlib

    text_bytes = public_key_pem.encode("utf-8")

    # Replicate Rust's hash_public_key: decode, trim, remove \r, SHA-256 hex.
    def _hash_like_rust(data: bytes) -> str:
        try:
            text = data.decode("utf-8")
        except UnicodeDecodeError:
            text = data.decode("utf-8", errors="replace")
        normalized = text.strip().replace("\r", "")
        return hashlib.sha256(normalized.encode("utf-8")).hexdigest()

    if _hash_like_rust(text_bytes) == expected_hash:
        return text_bytes

    # Try PEM-decode for armored binary keys.
    stripped = public_key_pem.strip()
    if stripped.startswith("-----BEGIN"):
        lines = [l for l in stripped.splitlines() if not l.startswith("-----")]
        try:
            decoded = b64mod.b64decode("".join(lines))
            if _hash_like_rust(decoded) == expected_hash:
                return decoded
        except Exception:
            pass

    return text_bytes


def seed_public_key_cache(agent_root: Path, agent_json: str, public_key_pem: str) -> None:
    """Write agent's public key to the local public_keys cache.

    Prefer the bytes already verified and cached by Rust trust logic. That avoids
    duplicating PEM decoding rules for binary algorithms like pq2025.
    """
    agent_data = json.loads(agent_json)
    signature = agent_data.get("jacsSignature", {})
    key_hash = signature["publicKeyHash"]
    signing_algorithm = signature.get("signingAlgorithm", "ring-Ed25519")

    raw_bytes = None
    trust_store_dir = os.environ.get("JACS_TRUST_STORE_DIR", "").strip()
    if trust_store_dir:
        trusted_key_path = Path(trust_store_dir) / "keys" / f"{key_hash}.pem"
        if trusted_key_path.exists():
            raw_bytes = trusted_key_path.read_bytes()

    if raw_bytes is None:
        raw_bytes = _pem_to_raw_key_bytes(public_key_pem, key_hash)

    public_keys_dir = agent_root / "jacs_data" / "public_keys"
    public_keys_dir.mkdir(parents=True, exist_ok=True)
    (public_keys_dir / f"{key_hash}.pem").write_bytes(raw_bytes)
    (public_keys_dir / f"{key_hash}.enc_type").write_text(signing_algorithm, encoding="utf-8")


# Fixtures


@pytest.fixture
def config_path(in_fixtures_dir, shared_config_path):
    """Get path to JACS config from shared fixtures.

    Uses in_fixtures_dir to ensure CWD is properly managed with cleanup.
    """
    path = os.environ.get("JACS_CONFIG_PATH", shared_config_path)
    if not os.path.exists(path):
        pytest.skip(f"JACS config not found at {path}")
    return path


@pytest.fixture
def loaded_agent(config_path):
    """Load agent for tests that need it. Reloads module to ensure clean state."""
    # Reload to ensure clean state (some tests may have reloaded and cleared it)
    import importlib
    importlib.reload(simple)
    info = simple.load(config_path)
    assert info is not None
    return info


# Test load()


class TestLoad:
    def test_load_returns_agent_info(self, config_path):
        """load() should return AgentInfo with valid fields."""
        info = simple.load(config_path)

        assert isinstance(info, AgentInfo)
        assert info.agent_id  # Should have an agent ID
        assert info.config_path == config_path

    def test_load_nonexistent_raises(self):
        """load() with nonexistent path should raise error."""
        with pytest.raises(JacsError):
            simple.load("/nonexistent/path/config.json")

    def test_is_loaded_after_load(self, config_path):
        """is_loaded() should return True after successful load."""
        simple.load(config_path)
        assert simple.is_loaded() is True


# Test verify_self()


class TestVerifySelf:
    def test_verify_self_valid(self, loaded_agent):
        """verify_self() should return valid=True for loaded agent."""
        result = simple.verify_self()

        assert isinstance(result, VerificationResult)
        assert result.valid is True
        assert len(result.errors) == 0

    def test_verify_self_without_load_raises(self):
        """verify_self() without loaded agent should raise AgentNotLoadedError."""
        # Reset the global agent state to ensure clean test
        import importlib
        importlib.reload(simple)

        with pytest.raises(AgentNotLoadedError):
            simple.verify_self()


# Test verify_standalone()


class TestVerifyStandalone:
    """verify_standalone() does not require load()."""

    def test_verify_standalone_invalid_json_returns_valid_false(self):
        """verify_standalone() with invalid JSON should return valid=False."""
        import importlib
        importlib.reload(simple)
        result = simple.verify_standalone("not json", key_resolution="local")
        assert isinstance(result, VerificationResult)
        assert result.valid is False
        assert result.signer_id == ""

    def test_verify_standalone_rejects_truthy_non_boolean_valid(self, monkeypatch):
        monkeypatch.setattr(
            simple,
            "_verify_document_standalone",
            lambda *_args, **_kwargs: {"valid": "false", "signer_id": "attacker"},
        )

        result = simple.verify_standalone("{}", key_resolution="local")

        assert result.valid is False
        assert result.signer_id == ""

    def test_verification_result_from_dict_rejects_non_boolean_security_flags(self):
        result = VerificationResult.from_dict(
            {
                "valid": "false",
                "signer_id": "attacker-selected-agent",
                "signer_public_key_hash": "attacker-selected-key",
                "timestamp": "2099-01-01T00:00:00Z",
                "content_hash_valid": 1,
                "signature_valid": "yes",
            }
        )

        assert result.valid is False
        assert result.signer_id == ""
        assert result.signer_public_key_hash == ""
        assert result.timestamp == ""
        assert result.content_hash_valid is False
        assert result.signature_valid is False

    def test_legacy_result_does_not_infer_identity_binding_from_boolean(self):
        result = VerificationResult.from_dict({"valid": True, "identity_bound": True})
        assert result.identity_binding_status == "unavailable"
        assert result.identity_bound is False

    def test_identity_binding_is_derived_from_valid_captured_status(self):
        result = VerificationResult.from_dict(
            {"valid": True, "identity_binding_status": "locally_enrolled"}
        )
        assert result.identity_bound is True
        invalid = VerificationResult.from_dict(
            {"valid": False, "identity_binding_status": "locally_enrolled"}
        )
        assert invalid.identity_binding_status == "unavailable"
        assert invalid.identity_bound is False

    def test_verify_standalone_tampered_suppresses_unauthenticated_signer_id(self):
        """Malformed input must not promote its attacker-controlled signer ID."""
        import importlib
        importlib.reload(simple)
        tampered = '{"jacsSignature":{"agentID":"test-agent"},"jacsSha256":"x"}'
        result = simple.verify_standalone(tampered, key_resolution="local")
        assert result.valid is False
        assert result.signer_id == ""

    def test_verify_standalone_extracts_signer_id(self, loaded_agent, in_fixtures_dir):
        """verify_standalone() with a real signed doc should extract signer_id even if key not resolvable."""
        signed = simple.sign_message({"standalone_test": True})
        signer = signed.signer_id
        # Reset global agent to prove standalone works without it
        simple.reset()
        assert not simple.is_loaded()

        result = simple.verify_standalone(
            signed.raw_json,
            key_resolution="local",
            key_directory=str(in_fixtures_dir / "jacs_keys"),
            data_directory=str(in_fixtures_dir / "jacs_data"),
        )
        assert isinstance(result, VerificationResult)
        assert result.signer_id == signer

    def test_verify_standalone_returns_result_type(self, loaded_agent, in_fixtures_dir):
        """verify_standalone() always returns a VerificationResult (never raises for bad docs)."""
        signed = simple.sign_message({"data": 1})
        simple.reset()
        result = simple.verify_standalone(
            signed.raw_json,
            key_resolution="local",
            key_directory=str(in_fixtures_dir / "jacs_keys"),
            data_directory=str(in_fixtures_dir / "jacs_data"),
        )
        assert isinstance(result, VerificationResult)
        # Either valid or invalid, but always a proper result
        assert isinstance(result.valid, bool)

    def test_verify_standalone_tampered_content_returns_invalid(self, loaded_agent, in_fixtures_dir):
        """verify_standalone() with tampered content should return valid=False."""
        signed = simple.sign_message({"important": "data"})
        # Tamper with the document content
        doc = json.loads(signed.raw_json)
        if "jacsDocument" in doc:
            doc["jacsDocument"]["content"] = "TAMPERED"
        else:
            doc["tampered_field"] = True
        tampered_json = json.dumps(doc)

        simple.reset()
        result = simple.verify_standalone(
            tampered_json,
            key_resolution="local",
            key_directory=str(in_fixtures_dir / "jacs_keys"),
            data_directory=str(in_fixtures_dir / "jacs_data"),
        )
        assert result.valid is False

    def test_verify_standalone_accepts_dict(self, loaded_agent, in_fixtures_dir):
        """verify_standalone() should accept a dict as well as a string."""
        signed = simple.sign_message({"dict_test": 42})
        doc_dict = json.loads(signed.raw_json)
        simple.reset()

        result = simple.verify_standalone(
            doc_dict,
            key_resolution="local",
            key_directory=str(in_fixtures_dir / "jacs_keys"),
            data_directory=str(in_fixtures_dir / "jacs_data"),
        )
        assert isinstance(result, VerificationResult)
        # signer_id should be extracted from the document
        assert result.signer_id != ""

    def test_verify_standalone_with_custom_key_directory(self, tmp_path):
        """verify_standalone() with non-existent key dir should return valid=False (no keys found)."""
        import importlib
        importlib.reload(simple)
        fake_doc = json.dumps({"jacsSignature": {"agentID": "fake"}, "jacsHash": {"hash": "x"}})
        result = simple.verify_standalone(
            fake_doc,
            key_resolution="local",
            key_directory=str(tmp_path / "empty_keys"),
        )
        assert result.valid is False


# Test verify_dns()


class TestVerifyDns:
    """Tests for verify_dns() — DNS lookup will fail in test env, but function should not raise."""

    def test_verify_dns_returns_verification_result(self, loaded_agent):
        """verify_dns() should return a VerificationResult (not raise)."""
        agent_json = simple.export_agent()
        result = simple.verify_dns(agent_json, "example.com")
        assert isinstance(result, VerificationResult)
        # DNS lookup will fail in test env, so verified=False is expected
        assert result.valid is False

    def test_verify_dns_has_error_message_on_failure(self, loaded_agent):
        """verify_dns() should include a human-readable message on failure."""
        agent_json = simple.export_agent()
        result = simple.verify_dns(agent_json, "nonexistent-domain-xyz.invalid")
        assert isinstance(result, VerificationResult)
        assert result.valid is False
        assert len(result.errors) > 0
        assert isinstance(result.errors[0], str)

    def test_verify_dns_accepts_dict(self, loaded_agent):
        """verify_dns() should accept a dict as well as a string."""
        agent_json = simple.export_agent()
        agent_dict = json.loads(agent_json)
        result = simple.verify_dns(agent_dict, "example.com")
        assert isinstance(result, VerificationResult)

    def test_verify_dns_invalid_document(self):
        """verify_dns() with invalid agent document should return valid=False."""
        import importlib
        importlib.reload(simple)
        result = simple.verify_dns('{"not": "an agent"}', "example.com")
        assert isinstance(result, VerificationResult)
        assert result.valid is False

    def test_verify_dns_rejects_truthy_non_boolean_verified(self, monkeypatch):
        monkeypatch.setattr(
            simple,
            "_verify_agent_dns",
            lambda *_args, **_kwargs: {
                "verified": "false",
                "agent_id": "attacker",
                "message": "not verified",
            },
        )

        result = simple.verify_dns("{}", "example.com")

        assert result.valid is False
        assert result.signer_id == ""
        assert result.errors == ["not verified"]


# Test DNS helpers


class TestDnsHelpers:
    def test_get_dns_record_without_load_raises(self):
        import importlib
        importlib.reload(simple)
        with pytest.raises((AgentNotLoadedError, JacsError)):
            simple.get_dns_record("example.com", 3600)

    def test_get_dns_record_returns_expected_format(self, loaded_agent):
        record = simple.get_dns_record("example.com", 3600)
        assert isinstance(record, str)
        assert "_v1.agent.jacs.example.com." in record
        assert "3600" in record
        assert "IN TXT" in record
        assert "v=jacs" in record
        assert "jacs_agent_id=" in record
        assert "alg=SHA-256" in record
        assert "enc=base64" in record
        assert "jac_public_key_hash=" in record

    def test_get_well_known_json_without_load_raises(self):
        import importlib
        importlib.reload(simple)
        with pytest.raises((AgentNotLoadedError, JacsError)):
            simple.get_well_known_json()

    def test_get_well_known_json_has_keys(self, loaded_agent):
        obj = simple.get_well_known_json()
        assert isinstance(obj, dict)
        assert "publicKey" in obj
        assert "publicKeyHash" in obj
        assert "algorithm" in obj
        assert "agentId" in obj


# Test update_agent()


class TestUpdateAgent:
    def test_update_agent_without_load_raises(self):
        """update_agent() without loaded agent should raise AgentNotLoadedError."""
        import importlib
        importlib.reload(simple)

        with pytest.raises(AgentNotLoadedError):
            simple.update_agent({"description": "test"})

    def test_update_agent_rejects_incomplete_data(self, loaded_agent):
        """update_agent() should reject incomplete agent data."""
        # Passing incomplete data should fail validation
        with pytest.raises(Exception, match=r"jacsId.*required|Failed to update"):
            simple.update_agent({"name": "test"})

    def test_update_agent_with_modified_document(self, loaded_agent):
        """update_agent() should update agent with modified document."""
        # Get the current agent document
        agent_doc = simple.export_agent()
        agent = json.loads(agent_doc)
        original_version = agent.get("jacsVersion")

        # Modify a field with valid enum value
        agent["jacsAgentType"] = "hybrid"

        # Update with modified document
        result = simple.update_agent(agent)

        assert isinstance(result, str)
        doc = json.loads(result)
        assert "jacsSignature" in doc
        assert doc["jacsAgentType"] == "hybrid"
        # Should have new version
        assert doc["jacsVersion"] != original_version

    def test_update_agent_with_json_string(self, loaded_agent):
        """update_agent() should accept a JSON string."""
        # Get the current agent document and modify it
        agent_doc = simple.export_agent()
        agent = json.loads(agent_doc)

        agent["jacsAgentType"] = "human-org"

        result = simple.update_agent(json.dumps(agent))

        assert isinstance(result, str)
        doc = json.loads(result)
        assert "jacsSignature" in doc
        assert doc["jacsAgentType"] == "human-org"


# Test update_document()


class TestUpdateDocument:
    def test_update_document_without_load_raises(self):
        """update_document() without loaded agent should raise AgentNotLoadedError."""
        import importlib
        importlib.reload(simple)

        with pytest.raises(AgentNotLoadedError):
            simple.update_document("doc-id", {"data": "test"})

    def test_update_document_fails_for_nonexistent(self, loaded_agent):
        """update_document() should fail for non-existent document."""
        with pytest.raises(Exception, match=r"not found|Failed to update"):
            simple.update_document("non-existent-id", {"data": "test"})

    # Note: update_document() requires the original document to be persisted to disk.
    # For a full test, documents would need to be created with persistence enabled.
    # This is demonstrated in the integration tests with proper fixtures.


# Test sign_message()


class TestSignMessage:
    def test_sign_dict(self, loaded_agent):
        """sign_message() should sign a dictionary."""
        data = {"action": "test", "value": 42}
        signed = simple.sign_message(data)

        assert isinstance(signed, SignedDocument)
        assert signed.document_id  # Should have a document ID
        assert signed.agent_id  # Should have agent ID
        assert signed.timestamp  # Should have timestamp
        assert signed.raw  # Should have raw JSON

    def test_sign_list(self, loaded_agent):
        """sign_message() should sign a list."""
        data = [1, 2, 3, "test"]
        signed = simple.sign_message(data)

        assert isinstance(signed, SignedDocument)
        assert signed.raw

    def test_sign_string(self, loaded_agent):
        """sign_message() should sign a string."""
        data = "Hello, JACS!"
        signed = simple.sign_message(data)

        assert isinstance(signed, SignedDocument)

    def test_sign_nested(self, loaded_agent):
        """sign_message() should handle nested structures."""
        data = {
            "level1": {
                "level2": {
                    "level3": [1, 2, {"key": "value"}]
                }
            }
        }
        signed = simple.sign_message(data)

        assert isinstance(signed, SignedDocument)

    def test_sign_produces_valid_json(self, loaded_agent):
        """sign_message() should produce valid JSON in raw field."""
        data = {"test": True}
        signed = simple.sign_message(data)

        parsed = json.loads(signed.raw)
        if parsed["jacsType"] == "header":
            assert parsed["jacsDocument"]["type"] == "message"
        else:
            assert parsed["jacsType"] == "message"
        assert "jacsSignature" in parsed


# Test verify()


class TestVerify:
    def test_verify_own_signature(self, loaded_agent):
        """verify() should validate documents we signed."""
        data = {"verified": True}
        signed = simple.sign_message(data)

        result = simple.verify(signed.raw)

        assert isinstance(result, VerificationResult)
        assert result.valid is True
        assert result.signer_id == signed.agent_id

    def test_verify_preserves_data(self, loaded_agent):
        """verify() should preserve the original data."""
        data = {"key": "value", "number": 123}
        signed = simple.sign_message(data)

        result = simple.verify(signed.raw)

        # The data should be accessible in result
        assert result.valid is True

    def test_verify_invalid_json(self, loaded_agent):
        """verify() should handle invalid JSON gracefully."""
        result = simple.verify("not valid json")

        assert result.valid is False
        assert len(result.errors) > 0

    def test_verify_tampered_document(self, loaded_agent):
        """verify() should detect tampering."""
        data = {"original": True}
        signed = simple.sign_message(data)

        # Tamper with the document
        doc = json.loads(signed.raw)
        doc["original"] = False  # Modify the data
        tampered = json.dumps(doc)

        result = simple.verify(tampered)

        # Should be invalid after tampering
        assert result.valid is False


# Test sign_file()


class TestSignFile:
    def test_sign_file_reference(self, loaded_agent, tmp_path):
        """sign_file() should sign a file in reference mode."""
        test_file = tmp_path / "test.txt"
        test_file.write_text("Hello, World!")

        signed = simple.sign_file(str(test_file), embed=False)

        assert isinstance(signed, SignedDocument)
        assert signed.document_id

    def test_sign_file_embed(self, loaded_agent, tmp_path):
        """sign_file() should sign a file with embedding."""
        test_file = tmp_path / "test.txt"
        test_file.write_text("Embedded content")

        signed = simple.sign_file(str(test_file), embed=True)

        assert isinstance(signed, SignedDocument)

        # Note: jacsFiles embedding only works for files within JACS data directory
        # For files outside the data directory, signing works but embedding is skipped
        doc = json.loads(signed.raw)
        assert "jacsSignature" in doc

    def test_sign_nonexistent_file_raises(self, loaded_agent):
        """sign_file() should raise for nonexistent files."""
        with pytest.raises(JacsError):
            simple.sign_file("/nonexistent/file.txt")


# Test get_public_key()


class TestGetPublicKey:
    def test_returns_pem(self, loaded_agent):
        """get_public_key() should return PEM formatted key."""
        pem = simple.get_public_key()

        assert pem.startswith("-----BEGIN")
        assert "KEY" in pem
        assert pem.strip().endswith("-----")


# Test get_agent_info()


class TestGetAgentInfo:
    def test_returns_info(self, loaded_agent):
        """get_agent_info() should return current agent info."""
        info = simple.get_agent_info()

        assert isinstance(info, AgentInfo)
        assert info.agent_id


# Integration test


class TestIntegration:
    def test_full_workflow(self, config_path):
        """Test complete sign-verify workflow."""
        # Load
        info = simple.load(config_path)
        assert info is not None

        # Verify self
        self_check = simple.verify_self()
        assert self_check.valid

        # Sign
        data = {
            "transaction_id": "tx-001",
            "amount": 100.50,
            "currency": "USD",
            "approved": True
        }
        signed = simple.sign_message(data)
        assert signed.document_id

        # Verify
        result = simple.verify(signed.raw)
        assert result.valid
        assert result.signer_id == info.agent_id


# Test Agreement Functions


class TestAgreementTypes:
    """Test agreement type dataclasses."""

    def test_signer_status_from_dict(self):
        """SignerStatus.from_dict should parse correctly."""
        data = {
            "agent_id": "agent-123",
            "signed": True,
            "signed_at": "2024-01-15T10:30:00Z"
        }
        status = SignerStatus.from_dict(data)

        assert status.agent_id == "agent-123"
        assert status.signed is True
        assert status.signed_at == "2024-01-15T10:30:00Z"

    def test_signer_status_from_dict_camelcase(self):
        """SignerStatus.from_dict should handle camelCase keys."""
        data = {
            "agentId": "agent-456",
            "signed": False,
            "signedAt": None
        }
        status = SignerStatus.from_dict(data)

        assert status.agent_id == "agent-456"
        assert status.signed is False
        assert status.signed_at is None

    def test_agreement_status_from_dict(self):
        """AgreementStatus.from_dict should parse correctly."""
        data = {
            "complete": False,
            "signers": [
                {"agent_id": "agent-1", "signed": True, "signed_at": "2024-01-15T10:30:00Z"},
                {"agent_id": "agent-2", "signed": False}
            ],
            "pending": ["agent-2"]
        }
        status = AgreementStatus.from_dict(data)

        assert status.complete is False
        assert len(status.signers) == 2
        assert status.signers[0].agent_id == "agent-1"
        assert status.signers[0].signed is True
        assert status.signers[1].agent_id == "agent-2"
        assert status.signers[1].signed is False
        assert status.pending == ["agent-2"]

    @pytest.mark.parametrize("malformed", ["false", 1, {}, None])
    def test_agreement_security_booleans_require_literal_true(self, malformed):
        status = AgreementStatus.from_dict(
            {
                "complete": malformed,
                "signers": [{"agent_id": "agent-1", "signed": malformed}],
                "pending": ["agent-1"],
            }
        )

        assert status.complete is False
        assert status.signers[0].signed is False


class TestCreateAgreement:
    """Test create_agreement function."""

    def test_create_agreement_without_load_raises(self):
        """create_agreement() without loaded agent should raise AgentNotLoadedError."""
        import importlib
        importlib.reload(simple)

        with pytest.raises(AgentNotLoadedError):
            simple.create_agreement(
                document={"proposal": "test"},
                agent_ids=["agent-1", "agent-2"]
            )

    def test_create_agreement_returns_signed_document(self, loaded_agent):
        """create_agreement() should return a SignedDocument."""
        agreement = simple.create_agreement(
            document={"proposal": "Test proposal"},
            agent_ids=[loaded_agent.agent_id],
            question="Do you approve?",
            context="This is a test agreement"
        )

        assert isinstance(agreement, SignedDocument)
        assert agreement.document_id
        assert agreement.agent_id
        assert agreement.raw_json

    def test_verify_names_the_agreement_as_not_covered(self, loaded_agent):
        """An agreement is added after signing and has its own signatures."""
        assert simple.verify(simple.sign_message({"a": 1})).unsigned_sections == []
        agreement = simple.create_agreement(
            document={"proposal": "Test proposal"},
            agent_ids=[loaded_agent.agent_id],
        )
        signed = simple.sign_agreement(agreement)

        for document in (agreement, signed):
            result = simple.verify(document)
            assert (result.valid, result.errors) == (True, [])
            assert result.unsigned_sections == ["jacsAgreement"]

    def test_unsigned_sections_agree_with_the_native_library(self):
        """The Python helper answers the same as the library for every case."""
        from jacs._verification import unsigned_sections

        cases = json.loads(
            (
                Path(__file__).parents[2]
                / "binding-core/tests/fixtures/unsigned_sections.json"
            ).read_text()
        )
        assert cases
        for case in cases:
            sections = unsigned_sections(case["document"], verified=True)
            assert sections == case["sections"], case["about"]

    def test_create_agreement_with_dict(self, loaded_agent):
        """create_agreement() should accept a dict."""
        agreement = simple.create_agreement(
            document={"data": "test"},
            agent_ids=[loaded_agent.agent_id]
        )

        assert isinstance(agreement, SignedDocument)

    def test_create_agreement_with_json_string(self, loaded_agent):
        """create_agreement() should accept a JSON string."""
        doc_str = json.dumps({"data": "test"})
        agreement = simple.create_agreement(
            document=doc_str,
            agent_ids=[loaded_agent.agent_id]
        )

        assert isinstance(agreement, SignedDocument)


class TestSignAgreement:
    """Test sign_agreement function."""

    def test_sign_agreement_without_load_raises(self):
        """sign_agreement() without loaded agent should raise AgentNotLoadedError."""
        import importlib
        importlib.reload(simple)

        with pytest.raises(AgentNotLoadedError):
            simple.sign_agreement(document={"test": True})

    def test_sign_agreement_adds_signature(self, loaded_agent):
        """sign_agreement() should add the current agent's signature."""
        # First create an agreement
        agreement = simple.create_agreement(
            document={"proposal": "Sign this"},
            agent_ids=[loaded_agent.agent_id]
        )

        # Then sign it
        signed = simple.sign_agreement(agreement)

        assert isinstance(signed, SignedDocument)
        assert signed.document_id


class TestCheckAgreement:
    """Test check_agreement function."""

    def test_check_agreement_without_load_raises(self):
        """check_agreement() without loaded agent should raise AgentNotLoadedError."""
        import importlib
        importlib.reload(simple)

        with pytest.raises(AgentNotLoadedError):
            simple.check_agreement(document={"test": True})

    def test_check_agreement_returns_status(self, loaded_agent):
        """check_agreement() should return AgreementStatus."""
        # Create and sign an agreement
        agreement = simple.create_agreement(
            document={"proposal": "Check this"},
            agent_ids=[loaded_agent.agent_id]
        )
        signed = simple.sign_agreement(agreement)

        # Check status
        status = simple.check_agreement(signed)

        assert isinstance(status, AgreementStatus)
        assert isinstance(status.complete, bool)
        assert isinstance(status.signers, list)
        assert isinstance(status.pending, list)

    def test_check_agreement_shows_completion(self, loaded_agent):
        """check_agreement() reports no pending signers but never reconstructs completion."""
        # Create agreement with only the loaded agent
        agreement = simple.create_agreement(
            document={"proposal": "Single signer"},
            agent_ids=[loaded_agent.agent_id]
        )

        # Sign it
        signed = simple.sign_agreement(agreement)

        # Every party signed, but legacy v1 inspection is closed: complete stays False
        status = simple.check_agreement(signed)
        assert status.complete is False  # v1 inspection never reconstructs completion
        assert len(status.pending) == 0


class TestAgreementWorkflow:
    """Integration tests for complete agreement workflows."""

    def test_single_party_agreement_workflow(self, loaded_agent):
        """Test complete single-party agreement workflow."""
        # Step 1: Create agreement
        proposal = {"action": "approve_budget", "amount": 10000}
        agreement = simple.create_agreement(
            document=proposal,
            agent_ids=[loaded_agent.agent_id],
            question="Do you approve this budget?",
            context="Q4 2024 budget request"
        )
        assert agreement.document_id

        # Step 2: Check status before signing should fail (strict agreement verification)
        with pytest.raises(JacsError):
            simple.check_agreement(agreement)

        # Step 3: Sign agreement
        signed = simple.sign_agreement(agreement)
        assert signed.document_id

        # Step 4: Check status (no pending signers; v1 inspection never reports complete)
        final_status = simple.check_agreement(signed)
        assert final_status.complete is False  # v1 inspection never reconstructs completion
        assert len(final_status.pending) == 0

        # Step 5: Verify the signed document is valid
        result = simple.verify(signed.raw_json)
        assert result.valid is True

    def test_two_party_agreement_requires_both_signatures(self, tmp_path):
        """Two distinct agents should both sign before agreement check succeeds."""
        password = "TestP@ss123!#"

        a1_root = tmp_path / "agent1"
        a2_root = tmp_path / "agent2"
        a1_root.mkdir()
        a2_root.mkdir()

        original_cwd = os.getcwd()
        try:
            os.chdir(a1_root)
            a1 = simple.create(
                name="pytest-agent-1",
                password=password,
                algorithm=TEST_ALGORITHM_INTERNAL,
                data_directory="jacs_data",
                key_directory="keys",
                config_path="jacs.config.json",
            )
            agent1_json = simple.export_agent()
            agent1_public_key = simple.get_public_key()

            os.chdir(a2_root)
            a2 = simple.create(
                name="pytest-agent-2",
                password=password,
                algorithm=TEST_ALGORITHM_INTERNAL,
                data_directory="jacs_data",
                key_directory="keys",
                config_path="jacs.config.json",
            )

            # Agent 1 creates agreement requiring signatures from both agents.
            os.chdir(a1_root)
            simple.load("jacs.config.json")
            agreement = simple.create_agreement(
                document={"proposal": "two-party-approval", "amount": 25000},
                agent_ids=[a1.agent_id, a2.agent_id],
                question="Do both parties approve?",
                context="Two-agent integration agreement test",
            )

            # Incomplete agreement must fail strict check before both signatures exist.
            with pytest.raises(JacsError):
                simple.check_agreement(agreement)

            signed_by_a1 = simple.sign_agreement(agreement)
            with pytest.raises(JacsError):
                simple.check_agreement(signed_by_a1)

            # Agent 2 signs and completion succeeds.
            os.chdir(a2_root)
            simple.load("jacs.config.json")
            simple.trust_agent_with_key(agent1_json, agent1_public_key)
            seed_public_key_cache(a2_root, agent1_json, agent1_public_key)
            signed_by_both = simple.sign_agreement(signed_by_a1)
            status = simple.check_agreement(signed_by_both)
            assert status.complete is False  # v1 inspection never reconstructs completion
            assert len(status.pending) == 0
        finally:
            os.chdir(original_cwd)


class TestAllAlgorithms:
    """Verify core sign/verify/trust/agreement flows work with each new-agent algorithm.

    Each parametrized test creates two agents and exercises sign, verify,
    trust, and two-party agreement in a single test to minimize agent
    creation overhead (pq2025 keygen is more expensive than Ed25519).
    """

    @pytest.mark.parametrize("algo", ["ring-Ed25519", "pq2025"])
    def test_full_flow(self, tmp_path, algo):
        """Sign/verify + two-party trust/agreement for one algorithm."""
        password = "TestP@ss123!#"
        a1_root = tmp_path / "agent1"
        a2_root = tmp_path / "agent2"
        a1_root.mkdir()
        a2_root.mkdir()

        original_cwd = os.getcwd()
        try:
            # --- Agent 1: create, sign, verify ---
            os.chdir(a1_root)
            a1 = simple.create(
                name="algo-agent-1",
                password=password,
                algorithm=algo,
                data_directory="jacs_data",
                key_directory="keys",
                config_path="jacs.config.json",
            )
            assert a1.agent_id

            signed = simple.sign_message({"algo": algo, "test": True})
            assert signed.document_id
            result = simple.verify(signed.raw_json)
            assert result.valid

            agent1_json = simple.export_agent()
            agent1_public_key = simple.get_public_key()

            # --- Agent 2: create ---
            os.chdir(a2_root)
            a2 = simple.create(
                name="algo-agent-2",
                password=password,
                algorithm=algo,
                data_directory="jacs_data",
                key_directory="keys",
                config_path="jacs.config.json",
            )

            # --- Two-party agreement ---
            os.chdir(a1_root)
            simple.load("jacs.config.json")
            agreement = simple.create_agreement(
                document={"proposal": f"test-{algo}"},
                agent_ids=[a1.agent_id, a2.agent_id],
                question="Approve?",
            )
            signed_by_a1 = simple.sign_agreement(agreement)

            os.chdir(a2_root)
            simple.load("jacs.config.json")
            simple.trust_agent_with_key(agent1_json, agent1_public_key)
            seed_public_key_cache(a2_root, agent1_json, agent1_public_key)
            signed_by_both = simple.sign_agreement(signed_by_a1)
            status = simple.check_agreement(signed_by_both)
            assert status.complete is False  # v1 inspection never reconstructs completion
            assert len(status.pending) == 0
        finally:
            os.chdir(original_cwd)
            simple.reset()


class TestAudit:
    """Tests for audit() security audit and health checks."""

    def test_audit_returns_structured_report(self, in_fixtures_dir, shared_config_path):
        """audit() returns the stable audit contract for a valid config."""
        result = simple.audit(config_path=shared_config_path, recent_n=1)
        assert_audit_result(result)

    def test_audit_summary_mentions_component_health(self, in_fixtures_dir, shared_config_path):
        """audit() summary should include the component lines from health_checks."""
        result = simple.audit(config_path=shared_config_path, recent_n=1)
        assert_audit_result(result)

        first_health = result["health_checks"][0]
        assert f"{first_health['name']}:" in result["summary"]
