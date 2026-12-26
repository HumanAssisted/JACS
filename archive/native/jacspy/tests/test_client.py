"""Tests for jacs.client.JacsClient instance-based API."""

import builtins
import json
import os
from pathlib import Path

import pytest

from jacs.client import JacsClient
from jacs.types import (
    SignedDocument,
    VerificationResult,
    AgentInfo,
    AgentNotLoadedError,
)
import jacs.simple as jacs_simple
import jacs.client as jacs_client
from conftest import TEST_ALGORITHM, TEST_ALGORITHM_INTERNAL


class TestEphemeralClients:
    """Tests using ephemeral (in-memory) clients."""

    def test_two_clients_different_ids(self):
        """Two ephemeral JacsClient instances must have different agent_ids."""
        client_a = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        client_b = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)

        assert client_a.agent_id != client_b.agent_id
        assert client_a.agent_id  # non-empty
        assert client_b.agent_id  # non-empty

    def test_client_sign_verify(self):
        """Sign a message and verify it round-trips correctly."""
        client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        signed = client.sign_message({"action": "approve", "amount": 42})

        assert isinstance(signed, SignedDocument)
        assert signed.document_id  # non-empty
        assert signed.raw_json  # non-empty

        result = client.verify(signed.raw_json)
        assert isinstance(result, VerificationResult)
        assert result.valid

    def test_client_context_manager(self):
        """Context manager should yield a usable client and reset on exit."""
        with JacsClient.ephemeral(algorithm=TEST_ALGORITHM) as client:
            assert client.agent_id  # usable inside block
            signed = client.sign_message("test")
            assert signed.document_id

        # After exiting, the client should be reset
        with pytest.raises((AgentNotLoadedError, AttributeError)):
            client.sign_message("should fail")

    def test_client_properties(self):
        """agent_id and name properties should be accessible."""
        client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        assert isinstance(client.agent_id, str)
        assert len(client.agent_id) > 0
        # name may be "ephemeral" or similar
        assert client.name is not None

    def test_client_verify_self(self):
        """verify_self should return valid for a freshly created ephemeral agent."""
        client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        result = client.verify_self()
        assert isinstance(result, VerificationResult)
        assert result.valid

    def test_client_reset(self):
        """After reset(), operations should raise."""
        client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        assert client.agent_id  # works before reset
        client.reset()
        with pytest.raises((AgentNotLoadedError, AttributeError)):
            _ = client.agent_id


class TestAgreements:
    """Tests for agreement methods on JacsClient (ephemeral agents)."""

    def test_client_agreement_with_options(self):
        """Create an agreement with timeout + quorum (flat kwargs).

        Note: ephemeral agents may not support full agreement workflows.
        This test verifies the method signature and argument passing.
        """
        client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        # Ephemeral agents raise JacsError for agreement operations
        # (agreements need persistent storage). Verify the method exists
        # and accepts the right kwargs.
        from jacs.types import JacsError

        with pytest.raises(JacsError):
            client.create_agreement(
                document={"proposal": "Merge repos"},
                agent_ids=["agent-1", "agent-2"],
                question="Do you approve?",
                timeout="2026-12-31T23:59:59Z",
                quorum=1,
            )


class TestGlobalReset:
    """Tests for the global reset function in simple.py."""

    def test_global_reset(self):
        """After jacs.reset(), the global agent should be None."""
        # Ensure it's clean first
        jacs_simple.reset()
        assert not jacs_simple.is_loaded()

        # The global _global_agent should be None after reset
        assert jacs_simple._global_agent is None
        assert jacs_simple._agent_info is None


def _resolved_config_path(config_path: Path, candidate: str) -> Path:
    if os.path.isabs(candidate):
        return Path(os.path.realpath(candidate))
    return Path(os.path.realpath(config_path.parent / candidate))


class TestPersistentQuickstart:
    def test_client_quickstart_uses_nested_config_path_and_restores_generated_password(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("JACS_PRIVATE_KEY_PASSWORD", raising=False)
        monkeypatch.delenv("JACS_SAVE_PASSWORD_FILE", raising=False)

        client = JacsClient.quickstart(
            name="client-test-agent",
            domain="client-test.example.com",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path="nested/jacs.config.json",
        )

        config_path = tmp_path / "nested" / "jacs.config.json"
        assert client.agent_id
        assert config_path.exists()
        assert os.environ.get("JACS_PRIVATE_KEY_PASSWORD") is None

        config = json.loads(config_path.read_text(encoding="utf-8"))
        data_dir = _resolved_config_path(config_path, config["jacs_data_directory"])
        key_dir = _resolved_config_path(config_path, config["jacs_key_directory"])
        assert client._agent_info is not None
        assert client._agent_info.config_path == os.path.realpath(config_path)
        assert client._agent_info.data_directory == os.path.realpath(data_dir)
        assert client._agent_info.key_directory == os.path.realpath(key_dir)
        assert data_dir.exists()
        assert key_dir.exists()

        signed = client.sign_message({"quickstart": True})
        assert signed.document_id

    def test_simple_quickstart_uses_nested_config_path_and_restores_generated_password(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        monkeypatch.delenv("JACS_PRIVATE_KEY_PASSWORD", raising=False)
        monkeypatch.delenv("JACS_SAVE_PASSWORD_FILE", raising=False)
        jacs_simple.reset()

        info = jacs_simple.quickstart(
            name="simple-test-agent",
            domain="simple-test.example.com",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path="nested/jacs.config.json",
        )

        config_path = tmp_path / "nested" / "jacs.config.json"
        assert info.agent_id
        assert config_path.exists()
        assert os.environ.get("JACS_PRIVATE_KEY_PASSWORD") is None

        config = json.loads(config_path.read_text(encoding="utf-8"))
        data_dir = _resolved_config_path(config_path, config["jacs_data_directory"])
        key_dir = _resolved_config_path(config_path, config["jacs_key_directory"])
        assert info.config_path == os.path.realpath(config_path)
        assert info.data_directory == os.path.realpath(data_dir)
        assert info.key_directory == os.path.realpath(key_dir)
        assert data_dir.exists()
        assert key_dir.exists()

        signed = jacs_simple.sign_message({"quickstart": True})
        assert signed.document_id
        jacs_simple.reset()

    def test_client_and_simple_load_return_same_resolved_metadata(
        self, tmp_path, monkeypatch
    ):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        jacs_simple.reset()

        created = JacsClient.quickstart(
            name="parity-agent",
            domain="parity.example.com",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path="nested/jacs.config.json",
        )
        config_path = tmp_path / "nested" / "jacs.config.json"

        client = JacsClient(config_path=str(config_path))
        simple_info = jacs_simple.load(str(config_path))

        assert client.agent_id == simple_info.agent_id
        assert client._agent_info is not None
        assert client._agent_info.config_path == simple_info.config_path
        assert client._agent_info.public_key_path == simple_info.public_key_path
        assert client._agent_info.private_key_path == simple_info.private_key_path
        assert client._agent_info.data_directory == simple_info.data_directory
        assert client._agent_info.key_directory == simple_info.key_directory
        assert client._agent_info.algorithm == simple_info.algorithm
        assert created.agent_id == simple_info.agent_id

    def test_client_load_does_not_reopen_config_in_python(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        config_path = tmp_path / "native" / "jacs.config.json"

        JacsClient.quickstart(
            name="client-native-load",
            domain="client-native.example.com",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path=str(config_path),
        )

        real_open = builtins.open

        def guarded_open(file, *args, **kwargs):
            if os.path.abspath(str(file)) == os.path.abspath(str(config_path)):
                raise AssertionError(
                    "Python wrapper should not reopen config during load()"
                )
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", guarded_open)

        client = JacsClient(config_path=str(config_path))
        assert client.agent_id

    def test_simple_load_does_not_reopen_config_in_python(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        jacs_simple.reset()
        config_path = tmp_path / "native-simple" / "jacs.config.json"

        JacsClient.quickstart(
            name="simple-native-load",
            domain="simple-native.example.com",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path=str(config_path),
        )

        real_open = builtins.open

        def guarded_open(file, *args, **kwargs):
            if os.path.abspath(str(file)) == os.path.abspath(str(config_path)):
                raise AssertionError("simple.py should not reopen config during load()")
            return real_open(file, *args, **kwargs)

        monkeypatch.setattr(builtins, "open", guarded_open)

        info = jacs_simple.load(str(config_path))
        assert info.agent_id
        jacs_simple.reset()


class TestVerifyByIdUsesNativeStorage:
    def test_client_verify_by_id_uses_native_document_lookup(self, monkeypatch):
        class FakeAgent:
            def verify_document(self, document):
                assert document == self.read
                return True

            def get_document_by_id(self, doc_id):
                assert doc_id == "doc-1:1"
                assert not hasattr(self, "read"), "read twice"
                self.read = json.dumps(
                    {
                        "jacsSignature": {
                            "agentID": "agent-1",
                            "publicKeyHash": "pkh-1",
                            "date": "2026-03-10T00:00:00Z",
                            "signatureContentVersion": "jacs-signature-v2",
                        }
                    }
                )
                return self.read

        def fail_open(*_args, **_kwargs):
            raise AssertionError("verify_by_id should not perform Python file reads")

        monkeypatch.setattr(builtins, "open", fail_open)
        client = JacsClient.__new__(JacsClient)
        client._strict = False
        client._agent = FakeAgent()
        client._agent_info = AgentInfo(
            agent_id="agent-1", version="1", config_path=None
        )

        result = client.verify_by_id("doc-1:1")

        assert result.valid is True
        assert result.signer_id == "agent-1"
        assert result.signer_public_key_hash == "pkh-1"
        assert result.timestamp == "2026-03-10T00:00:00Z"

    def test_simple_verify_by_id_uses_native_document_lookup(self, monkeypatch):
        class FakeAgent:
            def verify_document(self, document):
                assert document == self.read
                return True

            def get_document_by_id(self, doc_id):
                assert doc_id == "doc-2:1"
                assert not hasattr(self, "read"), "read twice"
                self.read = json.dumps(
                    {
                        "jacsSignature": {
                            "agentID": "agent-2",
                            "publicKeyHash": "pkh-2",
                            "date": "2026-03-10T00:00:01Z",
                            "signatureContentVersion": "jacs-signature-v2",
                        }
                    }
                )
                return self.read

        def fail_open(*_args, **_kwargs):
            raise AssertionError("verify_by_id should not perform Python file reads")

        monkeypatch.setattr(builtins, "open", fail_open)
        monkeypatch.setattr(jacs_simple, "_global_agent", FakeAgent())
        monkeypatch.setattr(
            jacs_simple,
            "_agent_info",
            AgentInfo(agent_id="agent-2", version="1", config_path=None),
        )
        monkeypatch.setattr(jacs_simple, "_strict", False)

        result = jacs_simple.verify_by_id("doc-2:1")

        assert result.valid is True
        assert result.signer_id == "agent-2"
        assert result.signer_public_key_hash == "pkh-2"
        assert result.timestamp == "2026-03-10T00:00:01Z"

    def test_client_verify_never_attributes_legacy_v1_mutable_metadata(self):
        class FakeAgent:
            def verify_document(self, _document):
                return True

        client = JacsClient.__new__(JacsClient)
        client._strict = False
        client._agent = FakeAgent()
        client._agent_info = None
        legacy = json.dumps(
            {
                "content": {"approved": True},
                "jacsSignature": {
                    "agentID": "attacker-selected-agent",
                    "publicKeyHash": "attacker-selected-key",
                    "date": "2099-01-01T00:00:00Z",
                },
            }
        )

        result = client.verify(legacy)

        assert result.valid is True
        assert result.signer_id == ""
        assert result.signer_public_key_hash == ""
        assert result.timestamp == ""

    @pytest.mark.parametrize("surface", ["client", "simple"])
    def test_invalid_v2_document_never_exposes_parsed_attribution(
        self, monkeypatch, surface
    ):
        class FakeAgent:
            def verify_document(self, _document):
                return False

        forged_v2 = json.dumps(
            {
                "content": {"approved": False},
                "jacsSignature": {
                    "agentID": "attacker-selected-agent",
                    "publicKeyHash": "attacker-selected-key",
                    "date": "2099-01-01T00:00:00Z",
                    "signatureContentVersion": "jacs-signature-v2",
                },
            }
        )

        if surface == "client":
            client = JacsClient.__new__(JacsClient)
            client._strict = False
            client._agent = FakeAgent()
            client._agent_info = None
            result = client.verify(forged_v2)
        else:
            monkeypatch.setattr(jacs_simple, "_global_agent", FakeAgent())
            monkeypatch.setattr(jacs_simple, "_strict", False)
            result = jacs_simple.verify(forged_v2)

        assert result.valid is False
        assert result.signer_id == ""
        assert result.signer_public_key_hash == ""
        assert result.timestamp == ""

    @pytest.mark.parametrize("surface", ["client", "simple"])
    def test_verify_by_id_never_attributes_legacy_v1_mutable_metadata(
        self, monkeypatch, surface
    ):
        class FakeAgent:
            def verify_document(self, _document):
                return True

            def get_document_by_id(self, _doc_id):
                return json.dumps(
                    {
                        "jacsSignature": {
                            "agentID": "attacker-selected-agent",
                            "publicKeyHash": "attacker-selected-key",
                            "date": "2099-01-01T00:00:00Z",
                        }
                    }
                )

        if surface == "client":
            client = JacsClient.__new__(JacsClient)
            client._strict = False
            client._agent = FakeAgent()
            client._agent_info = None
            result = client.verify_by_id("legacy:1")
        else:
            monkeypatch.setattr(jacs_simple, "_global_agent", FakeAgent())
            monkeypatch.setattr(jacs_simple, "_strict", False)
            result = jacs_simple.verify_by_id("legacy:1")

        assert result.valid is True
        assert result.signer_id == ""
        assert result.signer_public_key_hash == ""
        assert result.timestamp == ""

    @pytest.mark.parametrize("surface", ["client", "simple"])
    def test_invalid_v2_document_by_id_never_exposes_parsed_attribution(
        self, monkeypatch, surface
    ):
        class FakeAgent:
            def verify_document(self, _document):
                return False

            def get_document_by_id(self, _doc_id):
                return json.dumps(
                    {
                        "jacsSignature": {
                            "agentID": "attacker-selected-agent",
                            "publicKeyHash": "attacker-selected-key",
                            "date": "2099-01-01T00:00:00Z",
                            "signatureContentVersion": "jacs-signature-v2",
                        }
                    }
                )

        if surface == "client":
            client = JacsClient.__new__(JacsClient)
            client._strict = False
            client._agent = FakeAgent()
            client._agent_info = None
            result = client.verify_by_id("forged-v2:1")
        else:
            monkeypatch.setattr(jacs_simple, "_global_agent", FakeAgent())
            monkeypatch.setattr(jacs_simple, "_strict", False)
            result = jacs_simple.verify_by_id("forged-v2:1")

        assert result.valid is False
        assert result.signer_id == ""
        assert result.signer_public_key_hash == ""
        assert result.timestamp == ""


class TestVerificationResultNormalization:
    @pytest.mark.parametrize("surface", ["client", "simple"])
    def test_verify_self_requires_literal_true_before_attribution(
        self, monkeypatch, surface
    ):
        class FalseAgent:
            def verify_agent(self, _agentfile):
                return False

        info = AgentInfo(
            agent_id="attacker-selected-agent",
            version="1",
            public_key_hash="attacker-selected-key",
        )
        if surface == "client":
            client = JacsClient.__new__(JacsClient)
            client._strict = False
            client._agent = FalseAgent()
            client._agent_info = info
            result = client.verify_self()
        else:
            monkeypatch.setattr(jacs_simple, "_global_agent", FalseAgent())
            monkeypatch.setattr(jacs_simple, "_agent_info", info)
            monkeypatch.setattr(jacs_simple, "_strict", False)
            result = jacs_simple.verify_self()

        assert result.valid is False
        assert result.signer_id == ""
        assert result.signer_public_key_hash == ""
        assert result.content_hash_valid is False
        assert result.signature_valid is False

    def test_attestation_security_booleans_require_literal_true(self):
        class MalformedAgent:
            def verify_attestation(self, _document_key):
                return json.dumps(
                    {
                        "valid": "false",
                        "crypto": {
                            "signatureValid": "false",
                            "hashValid": 1,
                        },
                        "evidence": [
                            {
                                "digestValid": {},
                                "freshnessValid": "true",
                            }
                        ],
                        "chain": {
                            "valid": "true",
                            "links": [{"valid": 1}],
                        },
                        "errors": [],
                    }
                )

        client = JacsClient.__new__(JacsClient)
        client._strict = False
        client._agent = MalformedAgent()
        client._agent_info = None

        result = client.verify_attestation('{"jacsId":"attestation","jacsVersion":"1"}')

        assert result["valid"] is False
        assert result["crypto"]["signatureValid"] is False
        assert result["crypto"]["hashValid"] is False
        assert result["evidence"][0]["digestValid"] is False
        assert result["evidence"][0]["freshnessValid"] is False
        assert result["chain"]["valid"] is False
        assert result["chain"]["links"][0]["valid"] is False


class TestPasswordConfiguration:
    def test_client_load_configures_native_agent_password_store(self, monkeypatch):
        captured = {}

        class FakeAgent:
            def set_private_key_password(self, password):
                captured["password"] = password

            def load_with_info(self, config_path):
                captured["config_path"] = config_path
                return json.dumps(
                    {
                        "agent_id": "agent-3",
                        "version": "1",
                        "name": "agent-3",
                        "algorithm": TEST_ALGORITHM_INTERNAL,
                        "config_path": config_path,
                        "public_key_path": "/tmp/public.pem",
                        "private_key_path": "/tmp/private.pem.enc",
                        "data_directory": "/tmp/jacs_data",
                        "key_directory": "/tmp/jacs_keys",
                        "domain": "password.example.com",
                        "dns_record": "",
                    }
                )

        monkeypatch.setattr(jacs_client, "_JacsAgent", FakeAgent)
        monkeypatch.setattr(jacs_client.os.path, "exists", lambda _path: True)
        monkeypatch.setattr(
            jacs_client,
            "_resolve_private_key_password",
            lambda config_path, explicit_password=None: "InnerP@ss123!#",
        )

        previous_password = os.environ.get("JACS_PRIVATE_KEY_PASSWORD")
        os.environ["JACS_PRIVATE_KEY_PASSWORD"] = "OuterP@ss123!#"
        try:
            client = JacsClient()
            client._load_from_config("./nested/jacs.config.json")

            assert captured["password"] == "InnerP@ss123!#"
            assert captured["config_path"] == os.path.abspath(
                "./nested/jacs.config.json"
            )
            assert os.environ.get("JACS_PRIVATE_KEY_PASSWORD") == "OuterP@ss123!#"
            assert client.agent_id == "agent-3"
        finally:
            if previous_password is None:
                os.environ.pop("JACS_PRIVATE_KEY_PASSWORD", None)
            else:
                os.environ["JACS_PRIVATE_KEY_PASSWORD"] = previous_password
