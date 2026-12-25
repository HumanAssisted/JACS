"""Tests for jacs.adapters.fastapi — JacsMiddleware and @jacs_route."""

import gzip
import json
import zlib
from datetime import datetime, timedelta, timezone

import pytest

fastapi = pytest.importorskip("fastapi")
from starlette.testclient import TestClient  # noqa: E402

from jacs.adapters.fastapi import (  # noqa: E402
    JacsMiddleware,
    _max_document_size,
    jacs_route,
)
from jacs.client import JacsClient  # noqa: E402
from conftest import TEST_ALGORITHM


@pytest.fixture
def ephemeral_client():
    return JacsClient.ephemeral(algorithm=TEST_ALGORITHM)


# ---------------------------------------------------------------------------
# Helpers — tiny FastAPI apps for testing
# ---------------------------------------------------------------------------


def _make_app(client, **middleware_kwargs):
    """Return a FastAPI app with JacsMiddleware attached."""
    app = fastapi.FastAPI()
    app.add_middleware(JacsMiddleware, client=client, **middleware_kwargs)

    @app.get("/json")
    def get_json():
        return {"status": "ok", "value": 42}

    @app.get("/text")
    def get_text():
        from starlette.responses import PlainTextResponse

        return PlainTextResponse("plain text body")

    @app.post("/echo")
    async def echo(request: fastapi.Request):
        body = await request.json()
        return body

    return app


def _make_decompressing_app(client, **middleware_kwargs):
    """An app that reads compressed bodies, with JacsMiddleware around it."""
    app = fastapi.FastAPI()
    app.add_middleware(
        JacsMiddleware, client=client, sign_responses=False, **middleware_kwargs
    )

    @app.post("/echo")
    async def echo(request: fastapi.Request):
        body = await request.body()
        for coding in reversed(request.headers["content-encoding"].split(", ")):
            try:
                body = zlib.decompressobj(47).decompress(body)
            except zlib.error:
                body = zlib.decompressobj(-15).decompress(body)
        try:
            return json.loads(body)
        except ValueError:
            return {"error": "no JSON"}

    @app.post("/size")
    async def size(request: fastapi.Request):
        return len(await request.body())

    return app


# ---------------------------------------------------------------------------
# JacsMiddleware tests
# ---------------------------------------------------------------------------


class TestMiddlewareSignsResponses:
    """Middleware should sign outgoing JSON responses."""

    def test_json_response_is_signed(self, ephemeral_client):
        app = _make_app(ephemeral_client)
        client = TestClient(app)
        resp = client.get("/json")
        assert resp.status_code == 200
        data = resp.json()
        # A signed JACS envelope contains jacsSignature or jacsHash
        assert "jacsSignature" in data or "jacsHash" in data

    def test_signed_response_is_verifiable(self, ephemeral_client):
        app = _make_app(ephemeral_client)
        client = TestClient(app)
        resp = client.get("/json")
        data = resp.json()
        result = ephemeral_client.verify(json.dumps(data))
        assert result.valid

    def test_signing_failure_does_not_emit_downstream_body(self):
        broken_client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        broken_client.reset()
        app = _make_app(
            broken_client,
            verify_requests=False,
        )
        client = TestClient(app)

        resp = client.get("/json")

        assert resp.status_code == 500
        assert resp.json() == {"error": "JACS response signing failed"}
        assert "value" not in resp.text

    def test_unsigned_response_requires_explicit_opt_in(self):
        broken_client = JacsClient.ephemeral(algorithm=TEST_ALGORITHM)
        broken_client.reset()
        app = _make_app(
            broken_client,
            verify_requests=False,
            allow_unsigned_output=True,
        )
        client = TestClient(app)

        resp = client.get("/json")

        assert resp.status_code == 200
        assert resp.json() == {"status": "ok", "value": 42}


class TestMiddlewareVerifiesRequests:
    """Middleware should verify incoming signed POST bodies."""

    def test_signed_post_passes_verification(self, ephemeral_client):
        app = _make_app(ephemeral_client)
        client = TestClient(app)
        # Sign a payload, then POST it
        signed_doc = ephemeral_client.sign_message({"action": "test"})
        resp = client.post(
            "/echo",
            content=signed_doc.raw_json,
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 200

    def test_unsigned_post_passes_in_permissive_mode(self, ephemeral_client):
        app = _make_app(ephemeral_client, strict=False)
        client = TestClient(app)
        resp = client.post(
            "/echo",
            json={"action": "unsigned"},
        )
        assert resp.status_code == 200

    def test_invalid_claimed_signature_fails_closed_by_default(self, ephemeral_client):
        app = _make_app(ephemeral_client, sign_responses=False)
        client = TestClient(app)
        bad_body = json.dumps(
            {
                "jacsSignature": {"signature": "INVALID"},
                "jacsDocument": {"action": "must-not-pass"},
            }
        )

        resp = client.post(
            "/echo",
            content=bad_body,
            headers={"Content-Type": "application/json"},
        )

        assert resp.status_code == 401

    @pytest.mark.parametrize("encoding", ["utf-8", "utf-8-sig", "utf-16", "utf-32-be"])
    def test_every_json_encoding_of_the_body_is_verified(
        self, ephemeral_client, encoding
    ):
        app = _make_app(ephemeral_client, sign_responses=False)
        client = TestClient(app)
        signed = ephemeral_client.sign_message({"action": "test"}).raw_json
        changed = signed.replace("test", "changed")
        assert changed != signed

        def post(document):
            return client.post(
                "/echo",
                content=document.encode(encoding),
                headers={"Content-Type": "application/json"},
            )

        genuine = post(signed)
        assert genuine.status_code == 200
        assert genuine.json() == json.loads(signed)
        assert post(changed).status_code == 401

    @pytest.mark.parametrize(
        "content_encoding,compress",
        [
            ("gzip", gzip.compress),
            ("X-GZip", gzip.compress),
            ("deflate", zlib.compress),
            ("deflate", lambda body: zlib.compress(body)[2:-4]),
            ("deflate, gzip", lambda body: gzip.compress(zlib.compress(body))),
            ("gzip", lambda body: gzip.compress(body[:9]) + gzip.compress(body[9:])),
            # Some decoders ignore a missing end, or what comes after it.
            ("gzip", lambda body: gzip.compress(body)[:-8]),
            ("gzip", lambda body: gzip.compress(body) + b"rest"),
            ("gzip", lambda body: gzip.compress(body) + gzip.compress(b"rest")),
        ],
    )
    def test_a_compressed_body_is_verified(
        self, ephemeral_client, content_encoding, compress
    ):
        client = TestClient(_make_decompressing_app(ephemeral_client))
        signed = ephemeral_client.sign_message({"action": "test"}).raw_json
        changed = signed.replace("test", "changed")

        def post(document):
            return client.post(
                "/echo",
                content=compress(document.encode()),
                headers={"Content-Encoding": content_encoding},
            )

        genuine = post(signed)
        if genuine.json() != {"error": "no JSON"}:
            assert genuine.json() == json.loads(signed)
        assert genuine.status_code == 200
        assert post(changed).status_code == 401
        unsigned = post('{"action": "unsigned"}')
        assert unsigned.status_code == 200

    @pytest.mark.parametrize(
        "value",
        ["", "-1", "1_0", " 10", "10\n", "\u0663", "1e3", "+", "+500", "0500", "0"]
        + ["18446744073709551615", "18446744073709551616"]
        + [pytest.param("9" * 5000, id="very long")],
    )
    def test_the_size_limit_is_the_one_of_the_native_library(
        self, ephemeral_client, monkeypatch, value
    ):
        monkeypatch.setenv("JACS_MAX_DOCUMENT_SIZE", value)
        limit = _max_document_size()
        too_long = " " * (min(limit, 10 * 1024 * 1024) + 1)
        with pytest.raises(Exception) as refused:
            ephemeral_client._agent.verify_document(too_long)
        stated = f"maximum allowed size of {limit} bytes"
        assert (stated in str(refused.value)) == (len(too_long) > limit)

        # Whatever the value is, a compressed document is never passed on unread.
        client = TestClient(_make_decompressing_app(ephemeral_client))
        body = gzip.compress(b'{"jacsSignature": {"signature": "INVALID"}}')
        answer = client.post(
            "/echo", content=body, headers={"Content-Encoding": "gzip"}
        )
        assert answer.status_code == (413 if limit == 0 else 401)

    def test_a_compressed_document_counts_once_for_the_replay_check(
        self, ephemeral_client
    ):
        client = TestClient(
            _make_decompressing_app(ephemeral_client, auth_replay_protection=True)
        )
        body = gzip.compress(ephemeral_client.sign_message({"a": 1}).raw_json.encode())
        headers = {"Content-Encoding": "gzip"}
        answers = [client.post("/echo", content=body, headers=headers) for _ in "ab"]
        assert [answer.status_code for answer in answers] == [200, 401]

    def test_other_bodies_with_a_content_encoding_are_served(
        self, ephemeral_client, monkeypatch
    ):
        monkeypatch.setenv("JACS_MAX_DOCUMENT_SIZE", "50000")
        client = TestClient(_make_decompressing_app(ephemeral_client))
        signed = ephemeral_client.sign_message({"action": "test"}).raw_json
        table = b"a;b;c\n" * 100_000
        for content_encoding, body in [
            ("gzip", gzip.compress(table)),
            ("gzip", gzip.compress(b"")),
            ("br", b""),
            # The server has decoded the body, but left the header as it was.
            ("gzip", table),
            ("gzip", signed.encode()),
            ("br", signed.encode()),
            # Not a coding, but some clients send it.
            ("UTF-8", b"a=1&b=2"),
            ("identity", b"\xff\xfe\xfd"),
        ]:
            answer = client.post(
                "/size", content=body, headers={"Content-Encoding": content_encoding}
            )
            assert answer.status_code == 200, (content_encoding, body[:20])
            assert answer.json() == len(body)

    def test_a_body_that_cannot_be_checked_is_refused_with_the_reason(
        self, ephemeral_client, monkeypatch
    ):
        monkeypatch.setenv("JACS_MAX_DOCUMENT_SIZE", "50000")
        app = _make_decompressing_app(ephemeral_client)
        legacy_app = _make_decompressing_app(
            ephemeral_client, allow_unverified_passthrough=True
        )
        # The server must answer, not fail.
        client = TestClient(app, raise_server_exceptions=False)
        deep = b'{"jacsSignature": ' + b"[" * 200_000 + b"]" * 200_000 + b"}"
        large = b' {"jacsSignature": "' + b"a" * 50_000 + b'"}'
        for content_encoding, body, status, reason in [
            ("", deep, 400, "nested too deeply"),
            ("br", b"\x8b\x03", 415, "after JacsMiddleware"),
            ("br, gzip", gzip.compress(b"\x8b\x03"), 415, "after JacsMiddleware"),
            ("gzip", gzip.compress(large), 413, "JACS_MAX_DOCUMENT_SIZE"),
            ("gzip", gzip.compress(large.decode().encode("utf-16")), 413, "JACS_MAX"),
            ("gzip, gzip", gzip.compress(b"\0" * 50_001), 413, "JACS_MAX"),
            ("gzip", gzip.compress(b"{}")[:10] + b"\xff" * 9, 400, "damaged"),
            # Some decoders ignore a wrong checksum.
            ("gzip", gzip.compress(b"{}")[:-8] + b"\0" * 8, 400, "damaged"),
        ]:
            headers = {"Content-Encoding": content_encoding} if content_encoding else {}
            answer = client.post("/size", content=body, headers=headers)
            assert answer.status_code == status, reason
            assert reason in answer.json()["details"][0]
            legacy = TestClient(legacy_app).post("/size", content=body, headers=headers)
            assert (legacy.status_code, legacy.json()) == (200, len(body))

    def test_invalid_claimed_signature_passthrough_requires_explicit_opt_in(
        self, ephemeral_client
    ):
        app = _make_app(
            ephemeral_client,
            sign_responses=False,
            allow_unverified_passthrough=True,
        )
        client = TestClient(app)
        bad_body = json.dumps(
            {
                "jacsSignature": {"signature": "INVALID"},
                "jacsDocument": {"action": "legacy-passthrough"},
            }
        )

        resp = client.post(
            "/echo",
            content=bad_body,
            headers={"Content-Type": "application/json"},
        )

        assert resp.status_code == 200


class TestMiddlewareStrict:
    """Strict mode should reject invalid signatures."""

    def test_invalid_signature_returns_401(self, ephemeral_client):
        app = _make_app(ephemeral_client, strict=True)
        client = TestClient(app)
        # Post a body that claims to be signed but isn't valid
        bad_body = json.dumps(
            {
                "jacsSignature": {"signature": "INVALID"},
                "jacsDocument": {"action": "bad"},
            }
        )
        resp = client.post(
            "/echo",
            content=bad_body,
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 401

    def test_truthy_non_boolean_verification_flag_fails_closed(self, ephemeral_client):
        ephemeral_client.verify = lambda _raw: {"valid": "false", "errors": []}
        app = _make_app(ephemeral_client, strict=True, sign_responses=False)
        client = TestClient(app)
        body = json.dumps(
            {
                "jacsSignature": {"signature": "attacker-controlled"},
                "jacsDocument": {"action": "must-not-pass"},
            }
        )

        resp = client.post(
            "/echo",
            content=body,
            headers={"Content-Type": "application/json"},
        )

        assert resp.status_code == 401


class TestMiddlewarePassthrough:
    """Middleware should pass through non-JSON responses untouched."""

    def test_plain_text_not_signed(self, ephemeral_client):
        app = _make_app(ephemeral_client)
        client = TestClient(app)
        resp = client.get("/text")
        assert resp.status_code == 200
        assert resp.text == "plain text body"


class TestMiddlewareSignResponsesDisabled:
    """sign_responses=False should skip signing."""

    def test_no_signing_when_disabled(self, ephemeral_client):
        app = _make_app(ephemeral_client, sign_responses=False)
        client = TestClient(app)
        resp = client.get("/json")
        assert resp.status_code == 200
        data = resp.json()
        # Should be the raw endpoint response, not a JACS envelope
        assert data == {"status": "ok", "value": 42}


class TestMiddlewareVerifyDisabled:
    """verify_requests=False should skip verification."""

    def test_no_verify_when_disabled(self, ephemeral_client):
        app = _make_app(ephemeral_client, verify_requests=False)
        client = TestClient(app)
        bad_body = json.dumps(
            {
                "jacsSignature": {"signature": "INVALID"},
                "jacsDocument": {"action": "bad"},
            }
        )
        # Should pass through without verification even though signature is bad
        resp = client.post(
            "/echo",
            content=bad_body,
            headers={"Content-Type": "application/json"},
        )
        assert resp.status_code == 200


class TestMiddlewareAuthReplayProtection:
    """Replay protection for auth-style signed request flows."""

    def test_replay_rejected_when_enabled(self, ephemeral_client):
        app = _make_app(
            ephemeral_client,
            strict=True,
            auth_replay_protection=True,
            auth_max_age_seconds=60,
            auth_clock_skew_seconds=5,
        )
        client = TestClient(app)

        signed_doc = ephemeral_client.sign_message({"action": "replay-test"})
        headers = {"Content-Type": "application/json"}

        first = client.post("/echo", content=signed_doc.raw_json, headers=headers)
        assert first.status_code == 200

        second = client.post("/echo", content=signed_doc.raw_json, headers=headers)
        assert second.status_code == 401
        assert "replay" in second.text.lower()

    def test_replay_allowed_when_disabled(self, ephemeral_client):
        app = _make_app(
            ephemeral_client,
            strict=True,
            auth_replay_protection=False,
        )
        client = TestClient(app)

        signed_doc = ephemeral_client.sign_message({"action": "duplicate-ok"})
        headers = {"Content-Type": "application/json"}

        first = client.post("/echo", content=signed_doc.raw_json, headers=headers)
        second = client.post("/echo", content=signed_doc.raw_json, headers=headers)

        assert first.status_code == 200
        assert second.status_code == 200

    def test_future_timestamp_rejected_when_enabled(self, ephemeral_client):
        future_iso = (
            (datetime.now(timezone.utc) + timedelta(seconds=60))
            .isoformat()
            .replace("+00:00", "Z")
        )

        # Keep this as a middleware-path test by stubbing verify() to return
        # a successful cryptographic result with a future signature timestamp.
        ephemeral_client.verify = lambda _raw: {
            "valid": True,
            "data": {"action": "future"},
            "signerId": "agent-future",
            "timestamp": future_iso,
            "attachments": [],
            "errors": [],
        }

        app = _make_app(
            ephemeral_client,
            strict=True,
            auth_replay_protection=True,
            auth_max_age_seconds=60,
            auth_clock_skew_seconds=0,
        )
        client = TestClient(app)

        body = json.dumps(
            {
                "jacsId": "doc-future:1",
                "jacsSignature": {
                    "agentID": "agent-future",
                    "date": future_iso,
                    "signature": "future-signature",
                },
                "jacsDocument": {"action": "future"},
            }
        )
        headers = {"Content-Type": "application/json"}

        response = client.post("/echo", content=body, headers=headers)
        assert response.status_code == 401
        assert "future" in response.text.lower()


# ---------------------------------------------------------------------------
# @jacs_route decorator tests
# ---------------------------------------------------------------------------


class TestJacsRouteDecorator:
    """Per-endpoint @jacs_route decorator."""

    def test_decorator_signs_response(self, ephemeral_client):
        app = fastapi.FastAPI()

        @app.get("/signed")
        @jacs_route(client=ephemeral_client)
        def signed_endpoint():
            return {"result": "decorated"}

        client = TestClient(app)
        resp = client.get("/signed")
        assert resp.status_code == 200
        data = resp.json()
        assert "jacsSignature" in data or "jacsHash" in data

    def test_decorator_with_async_endpoint(self, ephemeral_client):
        app = fastapi.FastAPI()

        @app.get("/async-signed")
        @jacs_route(client=ephemeral_client)
        async def async_signed():
            return {"async": True}

        client = TestClient(app)
        resp = client.get("/async-signed")
        assert resp.status_code == 200
        data = resp.json()
        assert "jacsSignature" in data or "jacsHash" in data


# ---------------------------------------------------------------------------
# Dependency injection compatibility
# ---------------------------------------------------------------------------


class TestMiddlewareWithDependencyInjection:
    """Middleware works alongside FastAPI dependency injection."""

    def test_dependency_injection_still_works(self, ephemeral_client):
        app = fastapi.FastAPI()
        app.add_middleware(JacsMiddleware, client=ephemeral_client)

        def get_db():
            return {"db": "mock"}

        @app.get("/with-dep")
        def with_dep(db=fastapi.Depends(get_db)):
            return {"db_status": db["db"]}

        client = TestClient(app)
        resp = client.get("/with-dep")
        assert resp.status_code == 200
        data = resp.json()
        # Response should be signed AND contain our data
        assert "jacsSignature" in data or "jacsHash" in data
