"""FastAPI/Starlette middleware adapter for JACS.

Provides JacsMiddleware (signs responses, verifies requests) and a
@jacs_route decorator for per-endpoint signing.

Usage — middleware (all routes):
    from fastapi import FastAPI
    from jacs.adapters.fastapi import JacsMiddleware

    app = FastAPI()
    app.add_middleware(JacsMiddleware, client=my_client)

Usage — middleware with A2A discovery routes:
    app.add_middleware(JacsMiddleware, client=my_client, a2a=True)
    # Now serves /.well-known/agent-card.json and friends

Usage — decorator (single route):
    from jacs.adapters.fastapi import jacs_route

    @app.get("/signed")
    @jacs_route(client=my_client)
    def my_endpoint():
        return {"result": "data"}
"""

import json
import logging
import os
import re
import sys
import zlib
from functools import wraps
from typing import Any, List, Dict, NamedTuple, Optional, Tuple

try:
    from starlette.middleware.base import BaseHTTPMiddleware
    from starlette.requests import Request
    from starlette.responses import Response
except ImportError as _exc:
    raise ImportError(
        "starlette is required for jacs.adapters.fastapi. "
        "Install it with: pip install jacs[fastapi]"
    ) from _exc

from .base import BaseJacsAdapter
from .._replay import (
    InMemoryReplayCache,
    build_auth_replay_options,
    check_auth_replay,
)

logger = logging.getLogger("jacs.adapters.fastapi")


# Values of `Content-Encoding` that do not change the body. The names of character
# sets do not belong there, but some clients send them.
_NO_CODINGS = frozenset(
    ("", "identity", "none", "utf-8", "utf8", "us-ascii", "iso-8859-1", "latin1")
)
# Senders and handlers mix these up, so a body is read in each of the formats below,
# whatever the name.
_ZLIB_CODINGS = frozenset(("gzip", "x-gzip", "deflate"))
# Where the compressed data starts, and the `wbits` to read it: with a gzip or zlib
# header, without one, and after a zlib header that the reader skips.
_ZLIB_FORMATS = (
    (0, 32 + zlib.MAX_WBITS),
    (0, -zlib.MAX_WBITS),
    (2, -zlib.MAX_WBITS),
)
_GZIP_MAGIC = b"\x1f\x8b"

# Honest bodies stay far below these. They bound the work for the others.
_MAX_MEMBERS = 4096
_MAX_READINGS = 8

# Integers as text: Python refuses to read very long ones, other parsers do not.
_JSON = json.JSONDecoder(parse_int=str)
_JSON_SPACE = " \t\r\n"
# The start of a JSON object in any encoding.
_OBJECT_START = re.compile(rb"[\x00\xef\xbb\xbf\xfe\xff \t\r\n]*\{")
# A prefix containing only whitespace, BOMs, or NUL bytes could still lead to a JSON object.
_ONLY_OBJECT_PREFIX = re.compile(rb"[\x00\xef\xbb\xbf\xfe\xff \t\r\n]+")
_ZEROS = re.compile(rb"\x00*")


class _UncheckedBody(Exception):
    """A request body may hold a signed document that cannot be read here."""

    def __init__(self, status_code: int, reason: str) -> None:
        super().__init__(
            f"{reason}. JacsMiddleware passes such a body on unchecked with "
            "allow_unverified_passthrough=True"
        )
        self.status_code = status_code


class _Reading(NamedTuple):
    """What a decoder can read from a body."""

    content: bytes
    # Whether other decoders may read only the start of it: they stop at the end of
    # the first member, or where the data is damaged.
    partial: bool
    # Whether the compressed stream was truncated or errored before completing.
    damaged: bool = False
    # Whether the stream came from a recognized gzip/zlib header format (as opposed
    # to speculative headerless raw deflate on possibly plain UTF-8 text).
    has_header: bool = False


def _max_document_size() -> int:
    """The size limit of a JACS document, as the native library reads it: a decimal
    number that fits into its `usize`, or else the default.
    """
    value = os.environ.get("JACS_MAX_DOCUMENT_SIZE", "")
    number = re.fullmatch(r"\+?0*([0-9]{1,20})", value)
    if number is None or int(number[1]) > 2 * sys.maxsize + 1:
        return 10 * 1024 * 1024
    return int(number[1])


def _inflate(
    body: bytes, start: int, wbits: int, limit: int
) -> Tuple[bytes, Optional[int], Optional[zlib.error]]:
    """Decompress one member of a body, but no more than one byte beyond ``limit``.

    Returns the content, the position after the member or None if its end is
    missing, and the error if it is damaged. Its content is then what a handler has
    that reads the body in small pieces.
    """
    decoder = zlib.decompressobj(wbits)
    content = bytearray()
    size = 512
    while start < len(body) and len(content) <= limit:
        before = decoder.copy() if size > 1 else decoder
        piece = body[start : start + size]
        try:
            # Python refuses larger numbers than `sys.maxsize`.
            most = min(limit + 1 - len(content), sys.maxsize)
            content += decoder.decompress(piece, most)
        except zlib.error as exc:
            if size == 1:
                return bytes(content), None, exc
            decoder, size = before, 1
            continue
        start += len(piece)
        if decoder.eof:
            return bytes(content), start - len(decoder.unused_data), None
        if size > 1:
            size = min(2 * size, 16 * 1024)
    return bytes(content), None, None


def _decompress(outer: _Reading, limit: int) -> List[_Reading]:
    """Read a compressed body in every format, but no more than one byte beyond
    ``limit``. Returns nothing if it has none of the formats.
    """
    body = outer.content
    readings: List[_Reading] = []
    known_zlib_header = False
    for skipped, wbits in _ZLIB_FORMATS:
        if skipped and known_zlib_header:
            break  # so skipping a verified zlib header changes nothing
        has_header = wbits > 0
        content = bytearray()
        members = 0
        end: Optional[int] = skipped
        while end is not None and end < len(body) and len(content) <= limit:
            if members == _MAX_MEMBERS:
                raise _UncheckedBody(
                    400, f"the compressed body has more than {_MAX_MEMBERS} members"
                )
            start = end
            more, end, error = _inflate(body, start, wbits, limit - len(content))
            if error and has_header and (body.startswith(_GZIP_MAGIC, start) or more):
                raise _UncheckedBody(
                    400, f"the compressed body is damaged: {error}"
                ) from error
            if end is None and not more:
                break
            content += more
            members += 1
            if end is not None and has_header:
                # Some decoders skip zeros between the members.
                zeros = _ZEROS.match(body, end)
                end = zeros.end() if zeros else end
        if members:
            partial = outer.partial or members > 1 or end is None
            damaged = end is None and len(content) <= limit
            readings.append(_Reading(bytes(content), partial, damaged, has_header))
            known_zlib_header |= has_header and not body.startswith(_GZIP_MAGIC)
    return readings


def _signed_documents(body: bytes, content_encoding: str) -> List[str]:
    """Return every signed document that the application may read from a request
    body: from the body itself, and from what an inner middleware or the handler
    gets when it undoes codings that the ``Content-Encoding`` header names.

    Raises `_UncheckedBody` if there may be one that cannot be read here.
    """
    documents: List[str] = []

    def read_json(reading: _Reading) -> bool:
        """Keep the content if it is a signed document. Returns whether it is JSON."""
        # Decode it as `request.json()` does in the handler, so that no document gets
        # there in an encoding unknown here.
        encoding = json.detect_encoding(reading.content)
        try:
            if reading.partial:
                # Whatever a decoder reads of this, only the first value can be JSON
                # without something after it.
                text = reading.content.decode(encoding, "replace").lstrip(_JSON_SPACE)
                data, end = _JSON.raw_decode(text)
                text = text[:end]
            else:
                text = reading.content.decode(encoding, "surrogatepass")
                text = text.strip(_JSON_SPACE)
                data = _JSON.decode(text)
        except ValueError:
            return False  # so there is no signed document
        except RecursionError as exc:
            raise _UncheckedBody(400, "the JSON is nested too deeply") from exc
        if isinstance(data, dict) and "jacsSignature" in data and text not in documents:
            documents.append(text)
        return True

    readings = [_Reading(body, partial=False)]
    plain = read_json(readings[0])
    codings = [coding.strip() for coding in content_encoding.lower().split(",")]
    codings = [coding for coding in codings if coding not in _NO_CODINGS]
    plain_object = plain and bool(_OBJECT_START.match(body))
    has_zlib_coding = any(coding in _ZLIB_CODINGS for coding in codings)
    for coding in codings:
        # A server that has decoded the body may leave a single unsupported
        # header behind. Only tolerate it for a plain JSON object when no
        # compressed zlib coding is also present (avoiding multi-coding polyglots).
        if coding not in _ZLIB_CODINGS and not (
            plain_object and not has_zlib_coding and len(codings) == 1
        ):
            raise _UncheckedBody(
                415,
                f"cannot decode 'Content-Encoding: {coding[:40]}'. Add the middleware "
                "that decodes it after JacsMiddleware, so that it runs first",
            )

    limit = _max_document_size()
    total = 0
    # Their order does not matter, because each time all formats are tried.
    codings = [coding for coding in codings if coding in _ZLIB_CODINGS]
    for remaining in reversed(range(len(codings))):
        readings = [inner for outer in readings for inner in _decompress(outer, limit)]
        total += len(readings)
        if total > _MAX_READINGS:
            raise _UncheckedBody(400, "the body can be decompressed in too many ways")
        any_complete = False
        any_header_damaged = False
        any_raw_damaged = False
        any_readable_json = False
        for reading in readings:
            if reading.damaged:
                if reading.has_header:
                    any_header_damaged = True
                else:
                    any_raw_damaged = True
            else:
                any_complete = True
            if len(reading.content) <= limit:
                if read_json(reading):
                    any_readable_json = True
            # Other content than a JSON object holds no signature, however long.
            # Leading whitespace/BOM/NUL filling the entire inspected prefix may
            # still precede a JSON object, so reject it with 413 as well.
            elif (
                remaining
                or _OBJECT_START.match(reading.content)
                or _ONLY_OBJECT_PREFIX.fullmatch(reading.content)
            ):
                raise _UncheckedBody(
                    413,
                    f"the decompressed body is larger than {limit} bytes. "
                    "JACS_MAX_DOCUMENT_SIZE sets this limit",
                )
        if not any_complete and not any_readable_json:
            if any_header_damaged:
                raise _UncheckedBody(400, "the compressed body is truncated or damaged")
            if any_raw_damaged:
                try:
                    body.decode()
                except UnicodeDecodeError as exc:
                    raise _UncheckedBody(
                        400, "the compressed body is truncated or damaged"
                    ) from exc
    if codings and not total and not plain:
        try:
            body.decode()  # Text that is not compressed. The header is left over.
        except UnicodeDecodeError as exc:
            raise _UncheckedBody(
                400, f"the body is not in the format of 'Content-Encoding: {codings[-1]}'"
            ) from exc
    return documents


def _refusal(details: Optional[List[Any]], status_code: int = 401) -> Response:
    answer: Dict[str, Any] = {"error": "JACS signature verification failed"}
    if details is not None:
        answer["details"] = details
    return Response(
        content=json.dumps(answer),
        status_code=status_code,
        media_type="application/json",
    )


def _get_header_ci(headers: Any, name: str) -> str:
    """Read a header value case-insensitively from Starlette Headers or plain dicts."""
    value = headers.get(name)
    if value is not None:
        return value
    target = name.lower()
    for key, val in headers.items():
        if key.lower() == target:
            return val
    return ""


class JacsMiddleware(BaseHTTPMiddleware):
    """FastAPI/Starlette middleware that signs responses and verifies requests.

    Args:
        app: The ASGI application.
        client: An existing JacsClient instance. If None, one will be
            created via BaseJacsAdapter's default logic.
        config_path: Path to jacs.config.json (used only if client is None).
        strict: If True, signing failures raise. Verification failures return
            401 by default regardless of this setting.
        allow_unverified_passthrough: Dangerous compatibility opt-in that lets
            a request claiming a JACS signature continue after verification
            fails, and a request in which that claim cannot be looked for.
            Default False.
        allow_unsigned_output: Dangerous compatibility opt-in that lets a
            downstream JSON body escape unsigned after signing fails.
            Default False.
        allow_plain_signature_fallback: Compatibility option that permits an
            attestation request to downgrade to a plain signature. Default False.
        sign_responses: If True (default), outgoing JSON responses are signed.
        verify_requests: If True (default), incoming POST bodies with a
            ``jacsSignature`` field are verified, also if they are compressed
            with gzip or deflate. A body in another ``Content-Encoding``, or one
            that cannot be decompressed, is refused, unless a middleware added
            after this one decodes it first.
        auth_replay_protection: If True, enforce timestamp freshness and
            single-use signature replay protection for verified requests.
        auth_max_age_seconds: Maximum accepted signature age in seconds
            for auth replay protection mode.
        auth_clock_skew_seconds: Allowed future clock skew in seconds
            for auth replay protection mode.
        a2a: If True, serve A2A well-known discovery documents.
            The middleware intercepts requests to ``/.well-known/*``
            and responds directly.  Requires a ``client`` with a loaded
            agent.  Documents are cached at startup (not regenerated
            per request).
        a2a_skills: Optional list of JACS service dicts to override
            the agent's own services in the exported Agent Card.
    """

    def __init__(
        self,
        app: Any,
        client: Any = None,
        config_path: Optional[str] = None,
        strict: bool = False,
        sign_responses: bool = True,
        verify_requests: bool = True,
        auth_replay_protection: bool = False,
        auth_max_age_seconds: int = 30,
        auth_clock_skew_seconds: int = 5,
        allow_unverified_passthrough: bool = False,
        allow_unsigned_output: bool = False,
        allow_plain_signature_fallback: bool = False,
        a2a: bool = False,
        a2a_skills: Optional[List[Dict[str, Any]]] = None,
        attest: bool = False,
    ) -> None:
        self._adapter = BaseJacsAdapter(
            client=client,
            config_path=config_path,
            strict=strict,
            allow_unverified_passthrough=allow_unverified_passthrough,
            allow_unsigned_output=allow_unsigned_output,
            allow_plain_signature_fallback=allow_plain_signature_fallback,
            attest=attest,
        )
        self.sign_responses = sign_responses
        self.verify_requests = verify_requests
        self._auth_replay = build_auth_replay_options(
            enabled=auth_replay_protection,
            max_age_seconds=auth_max_age_seconds,
            clock_skew_seconds=auth_clock_skew_seconds,
        )
        self._replay_cache = InMemoryReplayCache()
        self._a2a_docs: Optional[Dict[str, Any]] = None

        if a2a:
            self._build_a2a_docs(a2a_skills)

        super().__init__(app)

    def _build_a2a_docs(
        self,
        skills: Optional[List[Dict[str, Any]]] = None,
    ) -> None:
        """Pre-build A2A well-known documents for serving."""
        jacs_client = self._adapter._client
        if jacs_client is None:
            logger.warning(
                "a2a=True but no JacsClient available; "
                "A2A discovery documents will not be served"
            )
            return

        try:
            from ..a2a import JACSA2AIntegration

            integration = JACSA2AIntegration(jacs_client)

            agent_json_str = jacs_client._agent.get_agent_json()
            agent_data: Dict[str, Any] = json.loads(agent_json_str)

            if skills:
                agent_data["skills"] = skills

            card = integration.export_agent_card(agent_data)

            # Build the full native card/JWKS/binding set. Never replace its
            # signed card or fall back to wrapper-created discovery data.
            public_key_b64 = agent_data.get("jacsPublicKey", "")
            well_known = integration.generate_well_known_documents(
                agent_card=card,
                jws_signature="",
                public_key_b64=public_key_b64 or "",
                agent_data=agent_data,
            )
            if skills is not None:
                native_skills = well_known["/.well-known/agent-card.json"].get(
                    "skills", []
                )
                if native_skills != skills:
                    raise RuntimeError(
                        "Cannot override A2A skills after the Agent Card is signed; "
                        "configure agent skills before middleware initialization"
                    )

            self._a2a_docs = well_known
        except Exception as e:
            logger.warning("Failed closed while building A2A documents: %s", e)
            raise RuntimeError(
                f"Cannot enable identity-bound A2A discovery middleware: {e}"
            ) from e

    _CORS_HEADERS = {
        "access-control-allow-origin": "*",
        "access-control-allow-methods": "GET, OPTIONS",
        "access-control-allow-headers": "Content-Type, Authorization",
        "cache-control": "public, max-age=3600",
    }

    def _check_document(self, raw_body: str) -> Optional[Response]:
        """Verify a signed document. Returns the response if it is refused."""
        try:
            verify_result = self._adapter.client.verify(raw_body)
            is_valid = (
                verify_result.get("valid") is True
                if isinstance(verify_result, dict)
                else getattr(verify_result, "valid", False) is True
            )
            errors = (
                verify_result.get("errors", [])
                if isinstance(verify_result, dict)
                else getattr(verify_result, "errors", [])
            )
            if is_valid:
                if not self._auth_replay.enabled:
                    return None
                replay_error = check_auth_replay(
                    raw_body, verify_result, self._replay_cache, self._auth_replay
                )
                return _refusal([replay_error]) if replay_error else None
        except Exception as exc:
            errors = None
            logger.warning("JACS signature verification failed: %s", exc)
        else:
            logger.warning("JACS signature verification failed: %s", errors)
        if self._adapter.allow_unverified_passthrough:
            return None
        return _refusal(errors)

    async def dispatch(self, request: Request, call_next):
        # --- Serve cached A2A well-known documents ---
        if self._a2a_docs and request.url.path.startswith("/.well-known/"):
            doc = self._a2a_docs.get(request.url.path)
            if doc is not None:
                content = json.dumps(doc).encode("utf-8")
                headers = {
                    **self._CORS_HEADERS,
                    "content-length": str(len(content)),
                }
                return Response(
                    content=content,
                    status_code=200,
                    headers=headers,
                    media_type="application/json",
                )

        # --- Verify incoming request body ---
        if self.verify_requests and request.method == "POST":
            body = await request.body()
            content_encoding = ",".join(request.headers.getlist("content-encoding"))
            try:
                for document in (
                    _signed_documents(body, content_encoding) if body else ()
                ):
                    refusal = self._check_document(document)
                    if refusal is not None:
                        return refusal
            except _UncheckedBody as exc:
                logger.warning("JACS signature verification failed: %s", exc)
                if not self._adapter.allow_unverified_passthrough:
                    return _refusal([str(exc)], exc.status_code)

        response = await call_next(request)

        # --- Sign outgoing JSON responses ---
        if self.sign_responses:
            content_type = _get_header_ci(response.headers, "content-type")
            if "application/json" in content_type:
                body = b""
                async for chunk in response.body_iterator:
                    body += chunk if isinstance(chunk, bytes) else chunk.encode()
                try:
                    data = json.loads(body.decode())
                    signed = self._adapter.sign_output_or_passthrough(data)
                    signed_bytes = (
                        signed.encode() if isinstance(signed, str) else signed
                    )
                    # Preserve repeated headers (such as multiple Set-Cookie headers),
                    # replacing content-length for the signed payload.
                    raw_headers = getattr(response, "raw_headers", None)
                    if raw_headers is not None:
                        signed_response = Response(
                            content=signed_bytes,
                            status_code=response.status_code,
                            media_type=response.media_type,
                        )
                        updated_raw_headers = [
                            (name, value)
                            for name, value in raw_headers
                            if name.lower() not in (b"content-length", b"transfer-encoding")
                        ]
                        updated_raw_headers.append(
                            (b"content-length", str(len(signed_bytes)).encode("latin-1"))
                        )
                        signed_response.raw_headers = updated_raw_headers
                        return signed_response

                    headers = {
                        name: value
                        for name, value in response.headers.items()
                        if name.lower() not in ("content-length", "transfer-encoding")
                    }
                    headers["content-length"] = str(len(signed_bytes))
                    return Response(
                        content=signed_bytes,
                        status_code=response.status_code,
                        headers=headers,
                        media_type=response.media_type,
                    )
                except Exception as exc:
                    logger.warning("JACS response signing failed: %s", exc)
                    failure = b'{"error":"JACS response signing failed"}'
                    return Response(
                        content=failure,
                        status_code=500,
                        headers={"content-length": str(len(failure))},
                        media_type="application/json",
                    )

        return response


def jacs_route(
    client: Any = None,
    config_path: Optional[str] = None,
    strict: bool = False,
    allow_unsigned_output: bool = False,
    allow_plain_signature_fallback: bool = False,
    attest: bool = False,
):
    """Decorator that signs a single FastAPI endpoint's response.

    The decorated function's return value is signed and the signed JACS
    document is returned as a dict (FastAPI will serialize it to JSON).

    Args:
        client: JacsClient instance (or None to auto-create).
        config_path: Path to jacs.config.json.
        strict: Raise on signing failure if True.
        allow_plain_signature_fallback: Permit failed attestation creation to
            downgrade to a plain signature. Default False.
        attest: If True, produce attestation documents.
    """
    adapter = BaseJacsAdapter(
        client=client,
        config_path=config_path,
        strict=strict,
        allow_unsigned_output=allow_unsigned_output,
        allow_plain_signature_fallback=allow_plain_signature_fallback,
        attest=attest,
    )

    def decorator(func):
        @wraps(func)
        async def wrapper(*args, **kwargs):
            result = func(*args, **kwargs)
            if hasattr(result, "__await__"):
                result = await result
            signed = adapter.sign_output_or_passthrough(result)
            return json.loads(signed)

        return wrapper

    return decorator


__all__ = ["JacsMiddleware", "jacs_route"]
