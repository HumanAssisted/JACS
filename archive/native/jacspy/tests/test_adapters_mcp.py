"""Tests for jacs.adapters.mcp — MCP tool registration and middleware."""

import base64
import gzip
import hashlib
import json
import os
import sys
from types import SimpleNamespace
from unittest.mock import MagicMock

import pytest

fastmcp = pytest.importorskip("fastmcp")

from jacs.adapters.mcp import (  # noqa: E402
    register_jacs_tools,
    register_a2a_tools,
    register_trust_tools,
    JacsMCPMiddleware,
    _validate_mcp_file_path,
    _is_untrust_allowed,
)
from jacs.client import JacsClient  # noqa: E402
from jacs.jacs import SimpleAgent, jacs_mcp_resolve_file_to_sign  # noqa: E402
from jacs.types import SignImageResult, VerifyImageResult  # noqa: E402
from conftest import TEST_ALGORITHM, TEST_ALGORITHM_INTERNAL  # noqa: E402


@pytest.fixture
def client():
    return JacsClient.ephemeral(algorithm=TEST_ALGORITHM)


# ---------------------------------------------------------------------------
# Fake FastMCP server for testing tool registration
# ---------------------------------------------------------------------------


class FakeMCP:
    """Minimal stand-in for FastMCP that captures tool registrations."""

    def __init__(self):
        self.tools = {}

    def tool(self, name: str = "", description: str = ""):
        def decorator(fn):
            self.tools[name] = {"fn": fn, "description": description}
            return fn

        return decorator

    def add_middleware(self, mw):
        self.middleware = mw


# ---------------------------------------------------------------------------
# register_jacs_tools — tool registration
# ---------------------------------------------------------------------------


class TestRegisterJacsTools:
    def test_registers_all_tools_by_default(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        expected = {
            "jacs_sign_document",
            "jacs_verify_document",
            "jacs_sign_file",
            "jacs_verify_self",
            "jacs_create_agreement",
            "jacs_sign_agreement",
            "jacs_check_agreement",
            "jacs_agent_info",
            "jacs_share_public_key",
            "jacs_export_agent",
            "jacs_share_agent",
            # v0.10.0 inline-text + media tools
            "jacs_sign_text",
            "jacs_verify_text",
            "jacs_sign_image",
            "jacs_verify_image",
            "jacs_extract_media_signature",
        }
        assert set(mcp.tools.keys()) == expected

    def test_registers_subset_of_tools(self, client):
        mcp = FakeMCP()
        register_jacs_tools(
            mcp, client=client, tools=["sign_document", "verify_document"]
        )
        assert "jacs_sign_document" in mcp.tools
        assert "jacs_verify_document" in mcp.tools
        assert len(mcp.tools) == 2

    def test_unknown_tool_raises_value_error(self, client):
        mcp = FakeMCP()
        with pytest.raises(ValueError, match="Unknown tool names"):
            register_jacs_tools(mcp, client=client, tools=["nonexistent"])

    def test_returns_mcp_server(self, client):
        mcp = FakeMCP()
        result = register_jacs_tools(mcp, client=client)
        assert result is mcp

    @pytest.mark.parametrize(
        ("registrar", "tool_name", "client_method", "arguments"),
        [
            (register_jacs_tools, "jacs_sign_document", "sign_message", ("{}",)),
            (register_a2a_tools, "jacs_export_agent_card", "export_agent_card", ()),
            (register_trust_tools, "jacs_trust_agent", "trust_agent", ("{}",)),
        ],
    )
    def test_strict_registration_reraises_tool_failures(
        self, registrar, tool_name, client_method, arguments
    ):
        failing_client = MagicMock()
        getattr(failing_client, client_method).side_effect = ValueError(
            "operation unavailable"
        )
        mcp = FakeMCP()
        registrar(mcp, client=failing_client, strict=True)

        with pytest.raises(ValueError, match="operation unavailable"):
            mcp.tools[tool_name]["fn"](*arguments)


# ---------------------------------------------------------------------------
# jacs_sign_document tool
# ---------------------------------------------------------------------------


class TestSignDocumentTool:
    def test_signs_json_content(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_document"]["fn"]

        result = fn(json.dumps({"message": "hello"}))
        parsed = json.loads(result)
        assert "jacsSignature" in parsed or "jacsHash" in parsed

    def test_signed_content_is_verifiable(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        sign_fn = mcp.tools["jacs_sign_document"]["fn"]
        verify_fn = mcp.tools["jacs_verify_document"]["fn"]

        signed = sign_fn(json.dumps({"data": "test"}))
        result = json.loads(verify_fn(signed))
        assert result["success"] is True
        assert result["valid"] is True

    def test_invalid_json_returns_error(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_document"]["fn"]

        result = fn("not valid json")
        parsed = json.loads(result)
        assert parsed["success"] is False

    @pytest.mark.parametrize(
        "raw",
        [
            "",
            '{"plain":true}',
            '{"jacsId":"d","jacsVersion":"1","jacsSignature":'
            '{"signature":"s","agentID":"a","agentVersion":"1",'
            '"publicKeyHash":"h","date":"now",'
            '"signatureContentVersion":"jacs-signature-v1"}}',
        ],
    )
    def test_sign_document_rejects_malformed_native_output(self, raw):
        malformed_client = MagicMock()
        malformed_client.sign_message.return_value.raw = raw
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=malformed_client, strict=True)

        with pytest.raises(ValueError, match="portable v2"):
            mcp.tools["jacs_sign_document"]["fn"]("{}")


# ---------------------------------------------------------------------------
# jacs_verify_document tool
# ---------------------------------------------------------------------------


class TestVerifyDocumentTool:
    def test_verifies_valid_document(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        signed = client.sign_message({"test": True})

        fn = mcp.tools["jacs_verify_document"]["fn"]
        result = json.loads(fn(signed.raw))
        assert result["success"] is True
        assert result["valid"] is True
        assert result["signer_id"] == client.agent_id
        assert "unsigned_sections" not in result

    def test_names_the_sections_that_the_signature_leaves_out(self, client):
        document = json.loads(client.sign_message({"amount": 100}).raw)
        document["jacsRegistration"] = document["jacsSignature"]
        del document["jacsSha256"]
        canonical = json.dumps(document, sort_keys=True, separators=(",", ":"))
        document["jacsSha256"] = hashlib.sha256(canonical.encode()).hexdigest()

        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        result = json.loads(mcp.tools["jacs_verify_document"]["fn"](json.dumps(document)))

        assert result["valid"] is True, result
        assert result["unsigned_sections"] == ["jacsRegistration"]

    def test_rejects_invalid_json(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_verify_document"]["fn"]
        result = json.loads(fn("not a signed document"))
        assert result.get("valid") is False or result.get("success") is False


# ---------------------------------------------------------------------------
# jacs_verify_self tool
# ---------------------------------------------------------------------------


class TestVerifySelfTool:
    def test_verify_self_succeeds(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_verify_self"]["fn"]

        result = json.loads(fn())
        assert result["success"] is True
        assert result["valid"] is True
        assert result["agent_id"] == client.agent_id


# ---------------------------------------------------------------------------
# jacs_verify_text tool
# ---------------------------------------------------------------------------


class TestVerifyTextTool:
    def test_success_and_valid_follow_the_current_text(
        self, client, tmp_path, monkeypatch
    ):
        monkeypatch.setenv("JACS_MCP_BASE_DIR", str(tmp_path))
        original = "Pay up to 100.\n"
        path = tmp_path / "policy.md"
        path.write_text(original)
        client.sign_text(str(path))
        signed = path.read_text()

        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client, tools=["verify_text"])
        verify = mcp.tools["jacs_verify_text"]["fn"]
        for text, status, success, valid in [
            (signed, "signed", True, True),
            (signed.replace("100", "5000"), "hash_mismatch", False, False),
            (signed + "Pay up to 5000.\n", "malformed", False, False),
            (original, "missing_signature", True, False),
        ]:
            path.write_text(text)
            answer = json.loads(verify("policy.md"))
            assert (answer["result"], answer["success"], answer["valid"]) == (
                status,
                success,
                valid,
            )


# ---------------------------------------------------------------------------
# jacs_agent_info tool
# ---------------------------------------------------------------------------


class TestAgentInfoTool:
    def test_returns_agent_info(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_agent_info"]["fn"]

        result = json.loads(fn())
        assert result["success"] is True
        assert result["agent_id"] == client.agent_id
        assert "config_path" not in result
        assert "public_key_path" not in result

    def test_export_agent_alias_returns_agent_info(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_export_agent"]["fn"]

        result = json.loads(fn())
        assert result["success"] is True
        assert "agent_json" in result


# ---------------------------------------------------------------------------
# jacs_create_agreement / jacs_sign_agreement / jacs_check_agreement
# ---------------------------------------------------------------------------


class TestAgreementTools:
    @pytest.fixture
    def persistent_client(self, tmp_path, monkeypatch):
        """Agreements require a persistent (non-ephemeral) client."""
        monkeypatch.chdir(tmp_path)
        return JacsClient.quickstart(
            name="mcp-agreement-agent",
            domain="mcp-agreement.example",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path=str(tmp_path / "jacs.config.json"),
        )

    def test_create_agreement(self, persistent_client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=persistent_client)
        fn = mcp.tools["jacs_create_agreement"]["fn"]

        result = fn(
            document=json.dumps({"proposal": "test"}),
            agent_ids=json.dumps([persistent_client.agent_id]),
        )
        parsed = json.loads(result)
        assert "jacsSignature" in parsed or "jacsHash" in parsed

    def test_sign_and_check_agreement(self, persistent_client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=persistent_client)

        # Create
        create_fn = mcp.tools["jacs_create_agreement"]["fn"]
        agreement = create_fn(
            document=json.dumps({"proposal": "sign me"}),
            agent_ids=json.dumps([persistent_client.agent_id]),
        )

        # Sign
        sign_fn = mcp.tools["jacs_sign_agreement"]["fn"]
        signed = sign_fn(agreement)
        assert json.loads(signed)  # valid JSON

        # Check
        check_fn = mcp.tools["jacs_check_agreement"]["fn"]
        status = json.loads(check_fn(signed))
        assert status["success"] is True
        assert status["complete"] is False  # v1 inspection never reconstructs completion
        assert isinstance(status["signers"], list)


# ---------------------------------------------------------------------------
# JacsMCPMiddleware
# ---------------------------------------------------------------------------


class TestJacsMCPMiddleware:
    def test_can_instantiate(self, client):
        mw = JacsMCPMiddleware(client=client)
        assert mw._sign is True
        assert mw._verify is False

    def test_can_disable_signing(self, client):
        mw = JacsMCPMiddleware(client=client, sign_tool_results=False)
        assert mw._sign is False

    def test_can_enable_verification(self, client):
        mw = JacsMCPMiddleware(client=client, verify_tool_inputs=True)
        assert mw._verify is True

    @pytest.mark.parametrize(
        "signed_argument",
        [
            '{ "jacsSignature" : {"signature":"test"}, "content": 1 }',
            {"jacsSignature": {"signature": "test"}, "content": 1},
        ],
    )
    async def test_real_fastmcp_context_dispatches_and_structurally_verifies_inputs(
        self, client, signed_argument
    ):
        from fastmcp.server.middleware import MiddlewareContext
        from mcp.types import CallToolRequestParams

        mw = JacsMCPMiddleware(
            client=client,
            verify_tool_inputs=True,
            sign_tool_results=False,
        )
        mw._adapter.verify_input = MagicMock(return_value={"verified": "payload"})
        context = MiddlewareContext(
            message=CallToolRequestParams(
                name="example",
                arguments={"input": signed_argument},
            ),
            method="tools/call",
        )

        async def call_next(received_context):
            assert received_context.message.arguments == {
                "input": {"verified": "payload"}
            }
            return "tool-result"

        assert await mw(context, call_next) == "tool-result"
        mw._adapter.verify_input.assert_called_once()

    @pytest.mark.parametrize("is_error", [False, True])
    async def test_real_tool_result_remains_fastmcp_compatible_and_signed(
        self, client, is_error
    ):
        from fastmcp.server.middleware import MiddlewareContext
        from fastmcp.tools import ToolResult
        from mcp.types import CallToolRequestParams

        mw = JacsMCPMiddleware(client=client)
        context = MiddlewareContext(
            message=CallToolRequestParams(name="example", arguments={}),
            method="tools/call",
        )

        async def call_next(_context):
            return ToolResult(
                content="raw output",
                structured_content={"value": 7},
                meta={"source": "test"},
                is_error=is_error,
            )

        result = await mw(context, call_next)

        assert isinstance(result, ToolResult)
        assert result.structured_content == {"value": 7}
        assert result.content[0].text == "raw output"
        assert result.meta["source"] == "test"
        assert result.is_error is is_error
        signed_document = result.meta["jacsSignedDocument"]
        signed_json = json.dumps(signed_document)
        assert client.verify(signed_json).valid is True
        verified_payload = mw._adapter.verify_input(signed_json)
        assert verified_payload["jacsDocument"]["content"] == {
            "content": [
                {"type": "text", "text": "raw output"},
            ],
            "structuredContent": {"value": 7},
            "meta": {"source": "test"},
            "isError": is_error,
        }
        mcp_result = result.to_mcp_result()
        assert mcp_result.structuredContent == {"value": 7}
        assert mcp_result.isError is is_error
        assert mcp_result.meta["jacsSignedDocument"] == signed_document

    async def test_create_task_result_keeps_protocol_type_and_attaches_proof(
        self, client
    ):
        from datetime import datetime, timezone

        from fastmcp.server.middleware import MiddlewareContext
        from mcp.types import CallToolRequestParams, CreateTaskResult, Task

        mw = JacsMCPMiddleware(client=client)
        context = MiddlewareContext(
            message=CallToolRequestParams(name="example", arguments={}),
            method="tools/call",
        )
        now = datetime.now(timezone.utc)
        original = CreateTaskResult(
            task=Task(
                taskId="task-1",
                status="working",
                createdAt=now,
                lastUpdatedAt=now,
                ttl=None,
            ),
            _meta={"source": "task-test"},
        )

        async def call_next(_context):
            return original

        result = await mw(context, call_next)

        assert isinstance(result, CreateTaskResult)
        assert result.task == original.task
        assert result.meta["source"] == "task-test"
        proof = result.meta["jacsSignedDocument"]
        assert client.verify(json.dumps(proof)).valid is True
        verified_payload = mw._adapter.verify_input(json.dumps(proof))
        assert verified_payload["jacsDocument"]["content"] == original.model_dump(
            by_alias=True,
            mode="json",
            exclude_none=True,
        )

    async def test_on_call_tool_signs_result(self, client):
        mw = JacsMCPMiddleware(client=client)

        class FakeContext:
            arguments = {}

        async def call_next(ctx):
            return json.dumps({"result": "data"})

        result = await mw.on_call_tool(FakeContext(), call_next)
        # Result should be a signed string
        parsed = json.loads(result)
        assert "jacsSignature" in parsed or "jacsHash" in parsed

    async def test_on_call_tool_passthrough_when_disabled(self, client):
        mw = JacsMCPMiddleware(client=client, sign_tool_results=False)

        class FakeContext:
            arguments = {}

        original = json.dumps({"result": "data"})

        async def call_next(ctx):
            return original

        result = await mw.on_call_tool(FakeContext(), call_next)
        assert result == original

    async def test_signing_failure_fails_closed_by_default(self, client):
        mw = JacsMCPMiddleware(client=client)
        mw._adapter.sign_output = lambda _value: (_ for _ in ()).throw(
            ValueError("signing unavailable")
        )

        class FakeContext:
            arguments = {}

        async def call_next(ctx):
            return '{"secret":"downstream output"}'

        with pytest.raises(ValueError, match="signing unavailable"):
            await mw.on_call_tool(FakeContext(), call_next)

    async def test_unsigned_output_requires_explicit_opt_in(self, client):
        mw = JacsMCPMiddleware(client=client, allow_unsigned_output=True)
        mw._adapter.sign_output = lambda _value: (_ for _ in ()).throw(
            ValueError("signing unavailable")
        )

        class FakeContext:
            arguments = {}

        async def call_next(ctx):
            return "legacy unsigned output"

        assert (
            await mw.on_call_tool(FakeContext(), call_next) == "legacy unsigned output"
        )

    async def test_strict_overrides_unsigned_output_opt_in(self, client):
        mw = JacsMCPMiddleware(
            client=client,
            strict=True,
            allow_unsigned_output=True,
        )
        mw._adapter.sign_output = lambda _value: (_ for _ in ()).throw(
            ValueError("signing unavailable")
        )

        class FakeContext:
            arguments = {}

        async def call_next(ctx):
            return "must-not-escape"

        with pytest.raises(ValueError, match="signing unavailable"):
            await mw.on_call_tool(FakeContext(), call_next)

    async def test_enabled_verification_fails_closed_by_default(self, client):
        mw = JacsMCPMiddleware(
            client=client,
            verify_tool_inputs=True,
            sign_tool_results=False,
        )
        mw._adapter.verify_input = lambda _value: (_ for _ in ()).throw(
            ValueError("invalid signature")
        )

        class FakeContext:
            arguments = {"input": '{"jacsSignature":{"signature":"bad"}}'}

        called = False

        async def call_next(ctx):
            nonlocal called
            called = True
            return "must-not-run"

        with pytest.raises(ValueError, match="invalid signature"):
            await mw.on_call_tool(FakeContext(), call_next)
        assert called is False

    async def test_unverified_input_passthrough_requires_explicit_opt_in(self, client):
        mw = JacsMCPMiddleware(
            client=client,
            verify_tool_inputs=True,
            sign_tool_results=False,
            allow_unverified_passthrough=True,
        )
        mw._adapter.verify_input = lambda _value: (_ for _ in ()).throw(
            ValueError("invalid signature")
        )

        class FakeContext:
            arguments = {"input": '{"jacsSignature":{"signature":"bad"}}'}

        async def call_next(ctx):
            return "legacy-result"

        result = await mw.on_call_tool(FakeContext(), call_next)
        assert result == "legacy-result"


# ---------------------------------------------------------------------------
# register_a2a_tools
# ---------------------------------------------------------------------------


class TestRegisterA2ATools:
    def test_registers_all_a2a_tools(self, client):
        mcp = FakeMCP()
        register_a2a_tools(mcp, client=client)
        expected = {
            "jacs_export_agent_card",
            "jacs_get_agent_card",
            "jacs_wrap_a2a_artifact",
            "jacs_sign_artifact",
            "jacs_verify_a2a_artifact",
            "jacs_assess_a2a_agent",
            "jacs_assess_remote_agent",
        }
        assert set(mcp.tools.keys()) == expected

    def test_export_agent_card_alias_returns_card(self, client):
        mcp = FakeMCP()
        register_a2a_tools(mcp, client=client)
        fn = mcp.tools["jacs_export_agent_card"]["fn"]

        result = json.loads(fn())
        assert result["success"] is True
        assert "agent_card" in result

    def test_get_agent_card_returns_card(self, client):
        mcp = FakeMCP()
        register_a2a_tools(mcp, client=client)
        fn = mcp.tools["jacs_get_agent_card"]["fn"]

        result = json.loads(fn())
        assert result["success"] is True
        assert "agent_card" in result
        card = result["agent_card"]
        assert "name" in card
        assert "capabilities" in card

    def test_sign_artifact_returns_signed(self, tmp_path, monkeypatch):
        monkeypatch.chdir(tmp_path)
        cl = JacsClient.quickstart(
            name="mcp-a2a-agent",
            domain="mcp-a2a.example",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path=str(tmp_path / "jacs.config.json"),
        )
        mcp = FakeMCP()
        register_a2a_tools(mcp, client=cl)
        fn = mcp.tools["jacs_sign_artifact"]["fn"]

        artifact = json.dumps({"task": "test", "data": "hello"})
        result = json.loads(fn(artifact, "task"))
        assert result["success"] is True
        signed = result["signed_artifact"]
        assert "jacsSignature" in signed or "jacsId" in signed

    def test_assess_remote_agent_open_policy(self, client):
        mcp = FakeMCP()
        register_a2a_tools(mcp, client=client)
        fn = mcp.tools["jacs_assess_remote_agent"]["fn"]

        card = json.dumps({"name": "Test", "capabilities": {}})
        result = json.loads(fn(card, "open"))
        assert result["success"] is True
        assert result["allowed"] is True

    def test_assess_remote_agent_verified_rejects_non_jacs(self, client):
        mcp = FakeMCP()
        register_a2a_tools(mcp, client=client)
        fn = mcp.tools["jacs_assess_remote_agent"]["fn"]

        card = json.dumps({"name": "Plain Agent", "capabilities": {}})
        result = json.loads(fn(card, "verified"))
        assert result["success"] is True
        assert result["allowed"] is False
        assert result["jacs_registered"] is False


# ---------------------------------------------------------------------------
# register_trust_tools
# ---------------------------------------------------------------------------


class TestRegisterTrustTools:
    def test_registers_all_trust_tools(self, client):
        mcp = FakeMCP()
        register_trust_tools(mcp, client=client)
        expected = {
            "jacs_trust_agent",
            "jacs_trust_agent_with_key",
            "jacs_untrust_agent",
            "jacs_list_trusted_agents",
            "jacs_list_trusted",
            "jacs_get_trusted_agent",
            "jacs_is_trusted",
        }
        assert set(mcp.tools.keys()) == expected

    def test_list_trusted_returns_list(self, client):
        mcp = FakeMCP()
        register_trust_tools(mcp, client=client)
        fn = mcp.tools["jacs_list_trusted"]["fn"]

        result = json.loads(fn())
        assert result["success"] is True
        assert isinstance(result["trusted_agents"], list)

    def test_is_trusted_returns_bool(self, client):
        mcp = FakeMCP()
        register_trust_tools(mcp, client=client)
        fn = mcp.tools["jacs_is_trusted"]["fn"]

        result = json.loads(fn("nonexistent-agent-id"))
        # May succeed with False or return error — either is acceptable
        assert isinstance(result, dict)


# ---------------------------------------------------------------------------
# JacsMCPMiddleware with a2a=True
# ---------------------------------------------------------------------------


class TestJacsMCPMiddlewareA2A:
    def test_a2a_flag_stored(self, client):
        mw = JacsMCPMiddleware(client=client, a2a=True)
        assert mw._a2a is True

    def test_register_tools_adds_a2a_and_trust(self, client):
        mcp = FakeMCP()
        mw = JacsMCPMiddleware(client=client, a2a=True)
        mw.register_tools(mcp)

        # Should have all 8 tools (4 A2A + 4 trust)
        assert "jacs_get_agent_card" in mcp.tools
        assert "jacs_sign_artifact" in mcp.tools
        assert "jacs_verify_a2a_artifact" in mcp.tools
        assert "jacs_assess_remote_agent" in mcp.tools
        assert "jacs_trust_agent" in mcp.tools
        assert "jacs_untrust_agent" in mcp.tools
        assert "jacs_list_trusted" in mcp.tools
        assert "jacs_is_trusted" in mcp.tools

    def test_register_tools_noop_without_a2a(self, client):
        mcp = FakeMCP()
        mw = JacsMCPMiddleware(client=client, a2a=False)
        mw.register_tools(mcp)
        assert len(mcp.tools) == 0


# ---------------------------------------------------------------------------
# Security: Path traversal prevention in jacs_sign_file (Vuln 1)
# ---------------------------------------------------------------------------


class TestSignFilePathTraversal:
    """jacs_sign_file only signs what really lies in the base directory."""

    @pytest.mark.parametrize(
        "path",
        [
            "/etc/passwd",
            "data/../../../etc/shadow",
            "C:\\Windows\\System32\\drivers\\etc\\hosts",
            "safe\x00/etc/passwd",
            "data/my-file.json",
            "",
        ],
    )
    def test_the_error_names_the_setting(self, client, path):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_file"]["fn"]

        result = json.loads(fn(path))
        assert result["success"] is False
        # The same for a file that does not exist and for one outside.
        assert "not an existing regular file" in result["error"]
        assert "JACS_MCP_BASE_DIR" in result["error"]


# ---------------------------------------------------------------------------
# Security: the file tools leave the agent's own files alone
# ---------------------------------------------------------------------------


class TestFileToolsAndTheAgentsOwnFiles:
    @pytest.fixture
    def folder(self, tmp_path, monkeypatch):
        """A content directory that also holds the agent's own files."""
        root = tmp_path.resolve()
        for name in (
            "docs/report.txt",
            "documents/contract.txt",
            "jacs_data/notes.txt",
            "trusted/agent.json",
        ):
            (root / name).parent.mkdir(exist_ok=True)
            (root / name).write_text(name)
        monkeypatch.setenv("JACS_PRIVATE_KEY_PASSWORD", "TestP@ss123!#")
        monkeypatch.setenv("JACS_KEYCHAIN_BACKEND", "disabled")
        monkeypatch.setenv("JACS_TRUST_STORE_DIR", str(root / "trusted"))
        monkeypatch.setenv("JACS_MCP_BASE_DIR", str(root))
        for name in (
            "OVERWRITE_OK",
            "FOLLOW_SYMLINKS",
            "SIGN_FILE_DIR",
            "ALLOW_DATA_DIR",
            "ALLOW_KEY_DIR",
        ):
            monkeypatch.delenv(f"JACS_MCP_{name}", raising=False)
        return root

    @pytest.fixture
    def tools(self, folder):
        disk_client = JacsClient.quickstart(
            name="mcp-files-agent",
            domain="mcp-files.example.com",
            algorithm=TEST_ALGORITHM_INTERNAL,
            config_path=str(folder / "jacs.config.json"),
        )
        disk_client.sign_message({"stored": True})
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=disk_client)
        return {name: tool["fn"] for name, tool in mcp.tools.items()}

    @staticmethod
    def signed_files(tools, path, **arguments):
        signed = json.loads(tools["jacs_sign_file"](str(path), **arguments))
        assert "jacsFiles" in signed, signed
        return {
            entry["path"]: gzip.decompress(base64.b64decode(entry["contents"])).decode()
            for entry in signed["jacsFiles"]
        }

    def test_files_beside_them_can_be_signed(self, folder, tools):
        (folder / "link.txt").symlink_to("docs/report.txt")
        (folder / "linked").symlink_to("docs")
        for name in (
            "docs/report.txt",
            "documents/contract.txt",
            "jacs_data/notes.txt",
            "docs/../docs/report.txt",
            "link.txt",
            "linked/report.txt",
        ):
            for path in (name, folder / name):
                content = (folder / name).read_text()
                # The document contains the file unless the caller says otherwise.
                assert self.signed_files(tools, path) == {
                    content.rsplit("/")[-1]: content
                }, path

    def test_a_folder_stands_for_every_file_in_it(self, folder, tools, tmp_path_factory):
        (folder / "docs/more").mkdir()
        (folder / "docs/more/b.txt").write_text("b")
        expected = {"docs/report.txt": "docs/report.txt", "docs/more/b.txt": "b"}
        for path in ("docs", folder / "docs"):
            assert self.signed_files(tools, path) == expected
        outside = tmp_path_factory.mktemp("outside").resolve() / "private.txt"
        outside.write_text("private")
        link = folder / "docs/more/z.txt"
        for target, reason in (
            (outside, "JACS_MCP_SIGN_FILE_DIR"),
            (folder / "jacs_keys/jacs.private.pem.enc", "protected config/key/trust"),
        ):
            link.symlink_to(target)
            result = json.loads(tools["jacs_sign_file"]("docs"))
            assert result["success"] is False
            assert reason in result["error"]
            assert "'more/z.txt'" in result["error"]
            link.unlink()

    def test_a_file_outside_needs_a_setting(
        self, folder, tools, tmp_path_factory, monkeypatch
    ):
        outside = tmp_path_factory.mktemp("outside").resolve() / "private.txt"
        outside.write_text("private")
        (folder / "link.txt").symlink_to(outside)
        paths = (outside, os.path.relpath(outside, folder), "link.txt")
        for path in paths:
            result = json.loads(tools["jacs_sign_file"](str(path)))
            assert result["success"] is False
            assert "JACS_MCP_SIGN_FILE_DIR" in result["error"]
            assert "JACS_MCP_BASE_DIR" in result["error"]
        # A folder for this tool alone: the other ones stay where they are.
        for allowed in (outside.parent, "/"):
            monkeypatch.setenv("JACS_MCP_SIGN_FILE_DIR", str(allowed))
            for path in paths:
                assert self.signed_files(tools, path) == {"private.txt": "private"}
            for tool in ("jacs_sign_text", "jacs_verify_text"):
                assert "MCP path policy" in tools[tool](os.path.relpath(outside, folder))
        monkeypatch.delenv("JACS_MCP_SIGN_FILE_DIR")
        monkeypatch.setenv("JACS_MCP_BASE_DIR", "/")
        for path in paths:
            assert self.signed_files(tools, path) == {"private.txt": "private"}
        # A relative path that does not start at `/` starts at the agent's folder.
        assert self.signed_files(tools, "docs/report.txt")
        result = json.loads(tools["jacs_sign_file"]("jacs.config.json"))
        assert "protected config/key/trust" in result["error"]

    def test_a_file_in_the_data_directory_can_be_referred_to(self, folder, tools):
        signed = tools["jacs_sign_file"]("jacs_data/notes.txt", embed=False)
        (entry,) = json.loads(signed)["jacsFiles"]
        assert (entry["path"], entry["embed"]) == ("notes.txt", False)
        assert json.loads(tools["jacs_verify_document"](signed))["valid"] is True

    def test_a_server_that_runs_in_the_root_needs_a_base_directory(
        self, folder, tools, monkeypatch
    ):
        report = str(folder / "docs/report.txt")
        monkeypatch.delenv("JACS_MCP_BASE_DIR")
        monkeypatch.chdir("/")
        for tool, path in (
            ("jacs_sign_file", report),
            ("jacs_sign_text", report[1:]),
            ("jacs_verify_text", report[1:]),
        ):
            result = json.loads(tools[tool](path))
            assert result["success"] is False
            assert "JACS_MCP_BASE_DIR" in result["error"], tool
        monkeypatch.setenv("JACS_MCP_BASE_DIR", "/")
        assert "MCP path policy" not in tools["jacs_verify_text"](report[1:])
        assert self.signed_files(tools, report)

    def test_the_data_directory_is_written_only_with_a_permission(
        self, folder, tools, monkeypatch
    ):
        monkeypatch.setenv("JACS_MCP_OVERWRITE_OK", "1")
        for base in (folder, folder / "jacs_data"):
            monkeypatch.setenv("JACS_MCP_BASE_DIR", str(base))
            name = os.path.relpath(folder / "jacs_data/notes.txt", base)
            for no_backup in (True, False):
                refused = json.loads(tools["jacs_sign_text"](name, no_backup))
                assert "protected config/key/trust" in refused["error"]
                assert "JACS_MCP_ALLOW_DATA_DIR=true" in refused["error"]
        assert (folder / "jacs_data/notes.txt").read_text() == "jacs_data/notes.txt"
        monkeypatch.setenv("JACS_MCP_ALLOW_DATA_DIR", "true")
        assert "protected" not in tools["jacs_sign_text"]("notes.txt")
        for name in ("agent/new.png", "public_keys/new.png"):
            refused = json.loads(tools["jacs_sign_image"]("notes.txt", name))
            assert "protected config/key/trust" in refused["error"]

    def test_a_key_dir_is_none_of_the_agents_own_folders(
        self, folder, tools, monkeypatch
    ):
        (folder / "peers").mkdir()
        verify = tools["jacs_verify_text"]
        assert "JACS_MCP_ALLOW_KEY_DIR=true" in verify("docs/report.txt", key_dir="peers")
        monkeypatch.setenv("JACS_MCP_ALLOW_KEY_DIR", "true")
        for name in ("peers", "peers/", "./peers", ".", "missing", folder / "peers"):
            result = verify("docs/report.txt", key_dir=str(name))
            assert "MCP path policy" not in result, name
        for name in ("jacs_keys", "jacs_data", "trusted"):
            refused = json.loads(verify("docs/report.txt", key_dir=name))
            assert "protected config/key/trust" in refused["error"], name
        outside = str(folder.parent)
        for name in ("..", outside):
            refused = json.loads(verify("docs/report.txt", key_dir=name))
            assert "JACS_MCP_ALLOW_KEY_DIR" in refused["error"], name
        # The user may keep keys beside them, in the data directory itself.
        monkeypatch.setenv("JACS_MCP_ALLOW_DATA_DIR", "true")
        assert "MCP path policy" not in verify("docs/report.txt", key_dir="jacs_data")
        for name in ("jacs_keys", "jacs_data/agent", "jacs_data/public_keys", "trusted"):
            refused = json.loads(verify("docs/report.txt", key_dir=name))
            assert "protected config/key/trust" in refused["error"], name
        monkeypatch.setenv("JACS_MCP_ALLOW_KEY_DIR", outside)
        for name in ("..", outside, "peers"):
            assert "MCP path policy" not in verify("docs/report.txt", key_dir=name), name

    def test_opt_in_settings_restore_0_17_0_file_policy(
        self, folder, tools, monkeypatch
    ):
        """Verify the opt-in env settings across document tools (JacsClient) and
        text/image tools (SimpleAgent loaded from the same config)."""
        png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAC"
            "hwGA60e6kgAAAABJRU5ErkJggg=="
        )
        (folder / "in.png").write_bytes(png)
        (folder / "docs/peers").mkdir()
        # Sign a peer file with a separate ephemeral signer and place its public key
        # in docs/peers so external key_dir verification exercises a real key lookup.
        peer_agent, _peer_info = SimpleAgent.ephemeral("ed25519")
        peer_file = folder / "docs/peer_signed.txt"
        peer_file.write_text("signed by external peer\n")
        peer_agent.sign_text(str(peer_file), no_backup=True)
        peer_verify = peer_agent.verify_text(str(peer_file))
        peer_sigs = (
            peer_verify["signatures"]
            if isinstance(peer_verify, dict)
            else peer_verify.signatures
        )
        peer_id = peer_sigs[0]["signer_id"]
        (folder / "docs/peers" / f"{peer_id.replace(':', '%3A')}.public.pem").write_text(
            peer_agent.get_public_key_pem()
        )

        # Disk JacsClient handles document/file tools; SimpleAgent handles text/image tools.
        config = str(folder / "jacs.config.json")
        media = JacsClient(config_path=config)
        media._agent = SimpleAgent.load(config)
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=media)
        tools = {
            name: mcp.tools[name]["fn"] if "text" in name or "image" in name else tool
            for name, tool in tools.items()
        }
        monkeypatch.delenv("JACS_MCP_BASE_DIR")
        monkeypatch.chdir(folder)
        in_data = (
            ("jacs_sign_text", {"file_path": "jacs_data/notes.txt"}),
            (
                "jacs_sign_image",
                {"input_path": "in.png", "output_path": "jacs_data/out.png"},
            ),
        )
        for tool, arguments in in_data:
            assert "JACS_MCP_ALLOW_DATA_DIR=true" in tools[tool](**arguments)
        monkeypatch.setenv("JACS_MCP_ALLOW_DATA_DIR", "true")
        # Version 0.17.0 already asked for this one.
        monkeypatch.setenv("JACS_MCP_ALLOW_KEY_DIR", "true")
        for tool, arguments in (
            *in_data,
            ("jacs_verify_text", {"file_path": "jacs_data/notes.txt"}),
            (
                "jacs_verify_text",
                {"file_path": "docs/peer_signed.txt", "key_dir": "docs/peers"},
            ),
            ("jacs_verify_image", {"file_path": "jacs_data/out.png"}),
            ("jacs_sign_text", {"file_path": "docs/report.txt"}),
            ("jacs_sign_image", {"input_path": "in.png", "output_path": "out.png"}),
        ):
            result = json.loads(tools[tool](**arguments))
            assert result["success"] is True, (tool, arguments, result)
            if tool == "jacs_verify_text":
                assert result["valid"] is True, (tool, arguments, result)
            if tool == "jacs_verify_image":
                assert result["status"] == "valid", (tool, arguments, result)
        assert self.signed_files(tools, "documents/contract.txt")
        for name in ("jacs.config.json", "jacs_keys/jacs.private.pem.enc"):
            refused = json.loads(tools["jacs_sign_file"](name))
            assert "protected config/key/trust" in refused["error"]

    def test_disk_jacs_client_mcp_text_and_image_tools_work_directly(
        self, folder, tools
    ):
        """A persistent JacsClient registered directly with MCP executes text
        and image tools without manually replacing _agent with SimpleAgent."""
        png = base64.b64decode(
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAC"
            "hwGA60e6kgAAAABJRU5ErkJggg=="
        )
        (folder / "in.png").write_bytes(png)

        signed_text = json.loads(tools["jacs_sign_text"]("docs/report.txt", no_backup=True))
        assert signed_text["success"] is True, signed_text

        verified_text = json.loads(tools["jacs_verify_text"]("docs/report.txt"))
        assert verified_text["success"] is True, verified_text
        assert verified_text["valid"] is True, verified_text

        signed_img = json.loads(tools["jacs_sign_image"]("in.png", "out.png"))
        assert signed_img["success"] is True, signed_img

        verified_img = json.loads(tools["jacs_verify_image"]("out.png"))
        assert verified_img["success"] is True, verified_img
        assert verified_img["status"] == "valid", verified_img

        extracted = json.loads(tools["jacs_extract_media_signature"]("out.png"))
        assert extracted["success"] is True, extracted
        assert extracted["payload"] is not None, extracted
        assert "jacsSignature" in extracted["payload"], extracted

    def test_the_example_server_checks_the_same(self, folder):
        """The FastMCP example passes on the information of the loaded agent."""
        info = SimpleNamespace(
            config_path=str(folder / "jacs.config.json"),
            key_directory=str(folder / "jacs_keys"),
            data_directory=str(folder / "jacs_data"),
            private_key_path=None,
            public_key_path=None,
        )
        for name in ("jacs.config.json", "jacs_keys/key.pem"):
            (folder / name).parent.mkdir(exist_ok=True)
            (folder / name).write_text(name)
        full = str(folder / "docs/report.txt")
        for path in ("docs/report.txt", full):
            assert jacs_mcp_resolve_file_to_sign(path, info) == path
            assert jacs_mcp_resolve_file_to_sign(path, info, base_first=True) == full
        for path in ("jacs.config.json", str(folder / "jacs_keys/key.pem")):
            with pytest.raises(ValueError, match="protected"):
                jacs_mcp_resolve_file_to_sign(path, info)
        for path in ("missing", __file__):
            with pytest.raises(ValueError, match="regular file or folder"):
                jacs_mcp_resolve_file_to_sign(path, info)
        # A folder stands for every file in it.
        for path in ("docs", str(folder / "docs")):
            assert jacs_mcp_resolve_file_to_sign(path, info) == path
        (folder / "docs/link").symlink_to(folder / "jacs_keys")
        for path in ("docs", ".", str(folder)):
            with pytest.raises(ValueError, match="protected.*the folder contains"):
                jacs_mcp_resolve_file_to_sign(path, info)

    def test_signing_in_place_checks_the_name_of_the_backup(
        self, folder, tools, monkeypatch
    ):
        monkeypatch.setenv("JACS_MCP_OVERWRITE_OK", "1")
        monkeypatch.setenv("JACS_PASSWORD_FILE", str(folder / "secret.bak"))
        (folder / "secret").write_text("text\n")
        (folder / "secret.bak").write_text("TestP@ss123!#")
        (folder / "in.png").write_bytes(
            base64.b64decode(
                "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAC"
                "hwGA60e6kgAAAABJRU5ErkJggg=="
            )
        )
        in_place = {
            "jacs_sign_text": {"file_path": "secret"},
            "jacs_sign_image": {"input_path": "in.png", "output_path": "secret"},
        }
        for tool, arguments in in_place.items():
            result = json.loads(tools[tool](**arguments))
            assert result["success"] is False, tool
            assert "protected config/key/trust" in result["error"], tool
        assert (folder / "secret").read_text() == "text\n"
        assert (folder / "secret.bak").read_text() == "TestP@ss123!#"
        # Without a backup there is nothing in the way.
        result = tools["jacs_sign_text"]("secret", no_backup=True)
        assert "protected" not in result
        (folder / "secret").unlink()
        assert "protected" not in tools["jacs_sign_image"](**in_place["jacs_sign_image"])
        assert (folder / "secret.bak").read_text() == "TestP@ss123!#"

    def test_no_file_tool_touches_them(self, folder, tools, monkeypatch):
        stored = [name for name in os.listdir(folder / "documents") if ":" in name]
        assert stored
        agents = os.listdir(folder / "jacs_data" / "agent")
        public_keys = os.listdir(folder / "jacs_data" / "public_keys")
        own = [
            "jacs.config.json",
            "jacs_keys/jacs.private.pem.enc",
            "jacs_keys/jacs.public.pem",
            "jacs_keys/jacs.keyring.json",
            "JACS_KEYS/jacs.private.pem.enc",
            f"documents/{stored[0]}",
            f"jacs_data/agent/{agents[0]}",
            f"jacs_data/public_keys/{public_keys[0]}",
            "trusted/agent.json",
        ]
        before = {
            path: path.read_bytes()
            for path in (folder / name for name in own)
            if path.exists()
        }
        assert len(before) >= len(own) - 1

        calls = []
        for name in own:
            calls += [
                ("jacs_sign_file", {"file_path": name, "embed": True}),
                ("jacs_sign_text", {"file_path": name}),
                ("jacs_verify_text", {"file_path": name}),
                ("jacs_sign_image", {"input_path": name, "output_path": "out.png"}),
                ("jacs_verify_image", {"file_path": name}),
                ("jacs_extract_media_signature", {"file_path": name}),
            ]
        calls += [
            ("jacs_sign_image", {"input_path": "docs/report.txt", "output_path": name})
            for name in (
                "jacs_keys/new.png",
                "jacs_data/new.png",
                "jacs.config.json.bak",
            )
        ]
        calls.append(("jacs_sign_file", {"file_path": "jacs_keys", "embed": True}))

        def reason(tool, name):
            if tool == "jacs_sign_file" and not (folder / name).exists():
                # On a disk where JACS_KEYS and jacs_keys are two names.
                return "not an existing regular file"
            return "protected config/key/trust"

        for tool, arguments in calls:
            result = json.loads(tools[tool](**arguments))
            assert result.get("success") is False, (tool, arguments)
            expected = reason(tool, arguments.get("file_path", ""))
            assert expected in result["error"], (tool, arguments)
        if sys.platform == "darwin":
            # Names that the system does not resolve to the usual ones.
            monkeypatch.setenv("JACS_MCP_BASE_DIR", "/")
            for prefix in ("System/Volumes/Data", ".nofollow"):
                for name in own:
                    raw = f"{prefix}{folder / name}"
                    for tool in ("jacs_sign_file", "jacs_sign_text", "jacs_verify_text"):
                        result = json.loads(tools[tool](raw))
                        assert result.get("success") is False, (tool, raw)
                        assert reason(tool, name) in result["error"], (tool, raw)
        for path, content in before.items():
            assert path.read_bytes() == content, path


class TestVerifyImageTool:
    @pytest.mark.parametrize(
        ("status", "success"),
        [
            ("valid", True),
            ("missing_signature", True),
            ("hash_mismatch", False),
            ("invalid_signature", False),
            ("key_not_found", False),
            ("malformed", False),
        ],
    )
    def test_succeeds_only_for_a_valid_signature_or_none(
        self, tmp_path, monkeypatch, status, success
    ):
        monkeypatch.setenv("JACS_MCP_BASE_DIR", str(tmp_path.resolve()))
        (tmp_path / "image.png").write_bytes(b"image")
        verifier = MagicMock(_agent_info=None)
        verifier.verify_image.return_value = VerifyImageResult(status=status)
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=verifier)

        result = json.loads(mcp.tools["jacs_verify_image"]["fn"]("image.png"))

        assert (result["success"], result["status"]) == (success, status)
        assert "unsigned_display_data" not in result

    def test_names_display_data(self, tmp_path, monkeypatch):
        monkeypatch.setenv("JACS_MCP_BASE_DIR", str(tmp_path.resolve()))
        (tmp_path / "image.png").write_bytes(b"image")
        verifier = MagicMock(_agent_info=None)
        verifier.verify_image.return_value = VerifyImageResult(
            status="valid",
            unsigned_display_data=["color"],
            missing_display_data=["orientation"],
        )
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=verifier)

        result = json.loads(mcp.tools["jacs_verify_image"]["fn"]("image.png"))

        assert result["success"] is True
        assert result["unsigned_display_data"] == ["color"]
        assert result["missing_display_data"] == ["orientation"]

    @pytest.mark.parametrize("unsigned", [[], ["orientation", "size"]])
    def test_signing_names_what_a_small_picture_has_no_room_for(
        self, tmp_path, monkeypatch, unsigned
    ):
        monkeypatch.setenv("JACS_MCP_BASE_DIR", str(tmp_path.resolve()))
        (tmp_path / "image.png").write_bytes(b"image")
        signer = MagicMock(_agent_info=None)
        signer.sign_image.return_value = SignImageResult(
            out_path="out.png",
            signer_id="signer",
            format="png",
            robust=True,
            unsigned_display_data=unsigned,
        )
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=signer)

        sign = mcp.tools["jacs_sign_image"]["fn"]
        result = json.loads(sign("image.png", "out.png", robust=True))

        assert result["success"] is True
        assert result.get("unsigned_display_data", []) == unsigned


class TestValidateMcpFilePath:
    """Unit tests for the _validate_mcp_file_path helper.

    PRD §4.2.6 / Issue 022: the Python helper now delegates to the Rust
    ``jacs_mcp_resolve_input_path`` PyO3 export. Test assertions match
    the Rust rejection envelope (rejection messages contain "rejected"
    or a layer-specific keyword like "symlink") rather than the previous
    Python-local heuristic strings, so the two layers can never drift.

    The accept tests pre-create the file in a tempdir and point
    ``JACS_MCP_BASE_DIR`` there, because the Rust policy enforces
    base-dir confinement (a layer the old Python heuristic skipped).
    """

    def _with_base_dir(self, body):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            prev = os.environ.get("JACS_MCP_BASE_DIR")
            os.environ["JACS_MCP_BASE_DIR"] = td
            try:
                body(td)
            finally:
                if prev is None:
                    os.environ.pop("JACS_MCP_BASE_DIR", None)
                else:
                    os.environ["JACS_MCP_BASE_DIR"] = prev

    def test_accepts_simple_filename(self):
        import os

        def body(base):
            with open(os.path.join(base, "state.json"), "w") as f:
                f.write("{}")
            _validate_mcp_file_path("state.json")  # should not raise

        self._with_base_dir(body)

    def test_accepts_relative_path(self):
        import os

        def body(base):
            os.makedirs(os.path.join(base, "data"))
            with open(os.path.join(base, "data", "state.json"), "w") as f:
                f.write("{}")
            _validate_mcp_file_path("data/state.json")  # should not raise

        self._with_base_dir(body)

    def test_rejects_empty(self):
        with pytest.raises(ValueError, match="cannot be empty"):
            _validate_mcp_file_path("")

    def test_rejects_absolute_path(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("/etc/passwd")

    def test_rejects_double_dot(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("a/../../etc/passwd")

    def test_rejects_dot_segment(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("a/./b")

    def test_rejects_windows_drive(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("C:\\Windows\\foo")

    def test_rejects_null_byte(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("foo\x00bar")


# ---------------------------------------------------------------------------
# Security: Untrust permission gate (Vuln 3)
# ---------------------------------------------------------------------------


class TestUntrustPermissionGate:
    """Confirm jacs_untrust_agent is blocked unless JACS_MCP_ALLOW_UNTRUST is set."""

    def test_untrust_blocked_by_default(self, client):
        """Without env var, untrust should return UNTRUST_DISABLED."""
        # Ensure the env var is not set
        os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)

        mcp = FakeMCP()
        register_trust_tools(mcp, client=client)
        fn = mcp.tools["jacs_untrust_agent"]["fn"]

        result = json.loads(fn("some-agent-id"))
        assert result["success"] is False
        assert result["error"] == "UNTRUST_DISABLED"
        assert "JACS_MCP_ALLOW_UNTRUST" in result["message"]

    def test_untrust_allowed_when_env_set(self, client):
        """With env var set to 'true', untrust should proceed (may fail for
        other reasons like agent not found, but NOT with UNTRUST_DISABLED)."""
        os.environ["JACS_MCP_ALLOW_UNTRUST"] = "true"
        try:
            mcp = FakeMCP()
            register_trust_tools(mcp, client=client)
            fn = mcp.tools["jacs_untrust_agent"]["fn"]

            result = json.loads(fn("nonexistent-agent-id"))
            # Should NOT be blocked by the permission gate
            assert result.get("error") != "UNTRUST_DISABLED"
        finally:
            os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)

    def test_untrust_allowed_with_value_1(self, client):
        """JACS_MCP_ALLOW_UNTRUST=1 should also work."""
        os.environ["JACS_MCP_ALLOW_UNTRUST"] = "1"
        try:
            mcp = FakeMCP()
            register_trust_tools(mcp, client=client)
            fn = mcp.tools["jacs_untrust_agent"]["fn"]

            result = json.loads(fn("nonexistent-agent-id"))
            assert result.get("error") != "UNTRUST_DISABLED"
        finally:
            os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)

    def test_is_untrust_allowed_false_by_default(self):
        os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)
        assert _is_untrust_allowed() is False

    def test_is_untrust_allowed_true(self):
        os.environ["JACS_MCP_ALLOW_UNTRUST"] = "true"
        try:
            assert _is_untrust_allowed() is True
        finally:
            os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)


# ---------------------------------------------------------------------------
# Security: Path traversal prevention in jacs_sign_file
# ---------------------------------------------------------------------------


class TestSignFilePathTraversalSecond:
    """Vuln 1: Ensure jacs_sign_file rejects path traversal attempts."""

    def test_rejects_absolute_unix_path(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_file"]["fn"]
        result = json.loads(fn("/etc/passwd", embed=True))
        assert result["success"] is False
        assert "JACS_MCP_BASE_DIR" in result["error"]

    def test_rejects_parent_directory_traversal(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_file"]["fn"]
        result = json.loads(fn("data/../../../etc/shadow", embed=True))
        assert result["success"] is False
        assert "JACS_MCP_BASE_DIR" in result["error"]

    def test_rejects_windows_drive_path(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_file"]["fn"]
        result = json.loads(fn("C:\\Windows\\System32\\drivers\\etc\\hosts"))
        assert result["success"] is False
        assert "JACS_MCP_BASE_DIR" in result["error"]

    def test_rejects_null_byte(self, client):
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_file"]["fn"]
        result = json.loads(fn("data/file\x00.json"))
        assert result["success"] is False
        assert "not an existing regular file" in result["error"]

    def test_allows_safe_relative_path(self, client):
        """A safe relative path should not be blocked by path validation
        (it may fail for other reasons like file-not-found)."""
        mcp = FakeMCP()
        register_jacs_tools(mcp, client=client)
        fn = mcp.tools["jacs_sign_file"]["fn"]
        result = json.loads(fn("data/my-file.json"))
        # Should NOT contain path traversal error — may have a different error
        assert "Absolute paths" not in result.get("error", "")
        assert "Path traversal" not in result.get("error", "")
        assert "Windows drive" not in result.get("error", "")


class TestValidateMcpFilePathSecond:
    """Second batch of unit tests for the _validate_mcp_file_path helper.

    PRD §4.2.6 / Issue 022: assertions match the Rust delegate's rejection
    envelope (case-insensitive "rejected") rather than the prior Python
    heuristic strings, since the helper now delegates to Rust.
    """

    def _with_base_dir(self, body):
        import os
        import tempfile

        with tempfile.TemporaryDirectory() as td:
            prev = os.environ.get("JACS_MCP_BASE_DIR")
            os.environ["JACS_MCP_BASE_DIR"] = td
            try:
                body(td)
            finally:
                if prev is None:
                    os.environ.pop("JACS_MCP_BASE_DIR", None)
                else:
                    os.environ["JACS_MCP_BASE_DIR"] = prev

    def test_rejects_empty(self):
        with pytest.raises(ValueError, match="cannot be empty"):
            _validate_mcp_file_path("")

    def test_rejects_absolute_unix(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("/etc/passwd")

    def test_rejects_absolute_backslash(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("\\server\\share")

    def test_rejects_windows_drive(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("C:\\Users\\test")

    def test_rejects_parent_traversal(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("foo/../../bar")

    def test_rejects_dot_segment(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("./foo")

    def test_rejects_null_byte(self):
        with pytest.raises(ValueError, match="(?i)rejected"):
            _validate_mcp_file_path("foo\x00bar")

    def test_accepts_simple_relative(self):
        import os

        def body(base):
            os.makedirs(os.path.join(base, "data"))
            with open(os.path.join(base, "data", "state.json"), "w") as f:
                f.write("{}")
            _validate_mcp_file_path("data/state.json")  # no exception

        self._with_base_dir(body)

    def test_accepts_filename_only(self):
        _validate_mcp_file_path("myfile.txt")  # no exception

    def test_accepts_nested_relative(self):
        _validate_mcp_file_path("a/b/c/d.json")  # no exception


# ---------------------------------------------------------------------------
# Security: Untrust permission gate
# ---------------------------------------------------------------------------


class TestUntrustPermissionGate:
    """Vuln 3: Ensure jacs_untrust_agent requires JACS_MCP_ALLOW_UNTRUST=true."""

    def test_untrust_blocked_by_default(self, client):
        """Without JACS_MCP_ALLOW_UNTRUST, untrust should be rejected."""
        # Ensure the env var is not set
        old = os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)
        try:
            mcp = FakeMCP()
            register_trust_tools(mcp, client=client)
            fn = mcp.tools["jacs_untrust_agent"]["fn"]
            result = json.loads(fn("some-agent-id"))
            assert result["success"] is False
            assert result["error"] == "UNTRUST_DISABLED"
            assert "disabled for security" in result["message"]
        finally:
            if old is not None:
                os.environ["JACS_MCP_ALLOW_UNTRUST"] = old

    def test_untrust_allowed_when_env_set(self, client):
        """With JACS_MCP_ALLOW_UNTRUST=true, untrust should proceed."""
        old = os.environ.get("JACS_MCP_ALLOW_UNTRUST")
        os.environ["JACS_MCP_ALLOW_UNTRUST"] = "true"
        try:
            mcp = FakeMCP()
            register_trust_tools(mcp, client=client)
            fn = mcp.tools["jacs_untrust_agent"]["fn"]
            result = json.loads(fn("nonexistent-agent-id"))
            # Should NOT contain UNTRUST_DISABLED — may succeed or fail for
            # other reasons (agent not found), but not the permission gate.
            assert result.get("error") != "UNTRUST_DISABLED"
        finally:
            if old is None:
                os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)
            else:
                os.environ["JACS_MCP_ALLOW_UNTRUST"] = old

    def test_untrust_blocked_with_false_value(self, client):
        """JACS_MCP_ALLOW_UNTRUST=false should still block."""
        old = os.environ.get("JACS_MCP_ALLOW_UNTRUST")
        os.environ["JACS_MCP_ALLOW_UNTRUST"] = "false"
        try:
            mcp = FakeMCP()
            register_trust_tools(mcp, client=client)
            fn = mcp.tools["jacs_untrust_agent"]["fn"]
            result = json.loads(fn("some-agent-id"))
            assert result["success"] is False
            assert result["error"] == "UNTRUST_DISABLED"
        finally:
            if old is None:
                os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)
            else:
                os.environ["JACS_MCP_ALLOW_UNTRUST"] = old

    def test_is_untrust_allowed_helper(self):
        """Direct test of the _is_untrust_allowed helper."""
        old = os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)
        try:
            assert _is_untrust_allowed() is False

            os.environ["JACS_MCP_ALLOW_UNTRUST"] = "true"
            assert _is_untrust_allowed() is True

            os.environ["JACS_MCP_ALLOW_UNTRUST"] = "1"
            assert _is_untrust_allowed() is True

            os.environ["JACS_MCP_ALLOW_UNTRUST"] = "TRUE"
            assert _is_untrust_allowed() is True

            os.environ["JACS_MCP_ALLOW_UNTRUST"] = "false"
            assert _is_untrust_allowed() is False

            os.environ["JACS_MCP_ALLOW_UNTRUST"] = ""
            assert _is_untrust_allowed() is False
        finally:
            if old is None:
                os.environ.pop("JACS_MCP_ALLOW_UNTRUST", None)
            else:
                os.environ["JACS_MCP_ALLOW_UNTRUST"] = old
