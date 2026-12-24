"""Image sign/verify/extract tests (PRD §3.2, §4.2, C1). Task 10.

Each test writes one of three embedded 16x16 images, so the suite needs no image
library and commits no binary fixtures.
"""

from __future__ import annotations

import base64

import pytest

# Skip entire module if native jacs module is not built.
jacs = pytest.importorskip("jacs")

from jacs import MissingSignatureError  # noqa: E402
from jacs.testing import jacs_agent  # noqa: F401, E402  # pytest fixture


# ---------------------------------------------------------------------------
# Helpers.
# ---------------------------------------------------------------------------


# Solid red RGBA PNG, blue JPEG and green lossy WebP.
_PNG = base64.b64decode(
    "iVBORw0KGgoAAAANSUhEUgAAABAAAAAQCAYAAAAf8/9hAAAAH0lEQVR4XmP8z8Dwn4ECwESBXjAY"
    "NWA0DEbTwWDJCwBYbQIexfh2bwAAAABJRU5ErkJggg=="
)
_JPEG = base64.b64decode(
    "/9j/4AAQSkZJRgABAQAAAQABAAD/2wBDAAgGBgcGBQgHBwcJCQgKDBQNDAsLDBkSEw8UHRofHh0a"
    "HBwgJC4nICIsIxwcKDcpLDAxNDQ0Hyc5PTgyPC4zNDL/2wBDAQkJCQwLDBgNDRgyIRwhMjIyMjIy"
    "MjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjIyMjL/wAARCAAQABADASIA"
    "AhEBAxEB/8QAFQABAQAAAAAAAAAAAAAAAAAAAAf/xAAUEAEAAAAAAAAAAAAAAAAAAAAA/8QAFQEB"
    "AQAAAAAAAAAAAAAAAAAABQf/xAAUEQEAAAAAAAAAAAAAAAAAAAAA/9oADAMBAAIRAxEAPwCOALiM"
    "f//Z"
)
_WEBP = base64.b64decode(
    "UklGRj4AAABXRUJQVlA4IDIAAADQAQCdASoQABAAAUAmJaACdLoB+AADsAD+6SIf+8+fufP3Pn/R"
    "n/+U/fI4/kcf/KBAAA=="
)


def _write_unsigned_png(path):
    path.write_bytes(_PNG)


def _write_unsigned_jpeg(path):
    path.write_bytes(_JPEG)


def _write_unsigned_webp(path):
    path.write_bytes(_WEBP)


# ---------------------------------------------------------------------------
# sign_image -> verify_image round-trips per format.
# ---------------------------------------------------------------------------


def test_sign_image_png(tmp_path, jacs_agent):
    src = tmp_path / "in.png"
    out = tmp_path / "out.png"
    _write_unsigned_png(src)

    result = jacs_agent.sign_image(str(src), str(out))

    assert result.format == "png"
    verify = jacs_agent.verify_image(str(out))
    assert verify.status == "valid"


def test_sign_image_jpeg(tmp_path, jacs_agent):
    src = tmp_path / "in.jpg"
    out = tmp_path / "out.jpg"
    _write_unsigned_jpeg(src)

    result = jacs_agent.sign_image(str(src), str(out))

    assert result.format == "jpeg"
    verify = jacs_agent.verify_image(str(out))
    assert verify.status == "valid"


def test_sign_image_webp(tmp_path, jacs_agent):
    src = tmp_path / "in.webp"
    out = tmp_path / "out.webp"
    _write_unsigned_webp(src)

    result = jacs_agent.sign_image(str(src), str(out))

    assert result.format == "webp"
    verify = jacs_agent.verify_image(str(out))
    assert verify.status == "valid"


# ---------------------------------------------------------------------------
# Issue 010 / PRD §10 eighth-pass — robust mode contract.
# ---------------------------------------------------------------------------


def test_sign_image_robust_webp_deferred(tmp_path, jacs_agent):
    """WebP + robust=True must fail with a 'webp robust mode deferred' error.

    Robust LSB embedding for WebP is gated until libwebp-sys lands; every
    binding is required to surface the deferral as a clean error rather than
    silently fall back to metadata-only.
    """
    src = tmp_path / "in.webp"
    out = tmp_path / "out.webp"
    _write_unsigned_webp(src)

    with pytest.raises(Exception) as excinfo:
        jacs_agent.sign_image(str(src), str(out), robust=True)
    msg = str(excinfo.value)
    assert "webp robust mode deferred" in msg, (
        f"expected 'webp robust mode deferred' in error, got: {msg}"
    )


def test_robust_mode_off_by_default(tmp_path, jacs_agent):
    """Default sign_image must NOT enable robust mode (PRD Q4)."""
    src = tmp_path / "in.png"
    out = tmp_path / "out.png"
    _write_unsigned_png(src)

    result = jacs_agent.sign_image(str(src), str(out))
    # SignImageResult exposes `robust` as a bool.
    assert result.robust is False, (
        f"default sign_image must not enable robust mode (got {result.robust!r})"
    )


# ---------------------------------------------------------------------------
# Permissive vs strict (C1).
# ---------------------------------------------------------------------------


def test_verify_image_permissive_missing_signature_status(tmp_path, jacs_agent):
    src = tmp_path / "plain.png"
    _write_unsigned_png(src)

    r = jacs_agent.verify_image(str(src))
    assert r.status == "missing_signature"


def test_verify_image_strict_missing_signature_raises(tmp_path, jacs_agent):
    src = tmp_path / "plain.png"
    _write_unsigned_png(src)

    with pytest.raises(MissingSignatureError):
        jacs_agent.verify_image(str(src), strict=True)


# ---------------------------------------------------------------------------
# extract_media_signature.
# ---------------------------------------------------------------------------


def test_extract_media_signature_png(tmp_path, jacs_agent):
    src = tmp_path / "in.png"
    out = tmp_path / "out.png"
    _write_unsigned_png(src)
    jacs_agent.sign_image(str(src), str(out))

    payload = jacs_agent.extract_media_signature(str(out))
    assert payload is not None
    assert isinstance(payload, str)
    assert len(payload) > 0


def test_extract_media_signature_unsigned_returns_none(tmp_path, jacs_agent):
    """Unsigned images (all three formats) return None from extract_media_signature."""
    for name, writer in (
        ("plain.png", _write_unsigned_png),
        ("plain.jpg", _write_unsigned_jpeg),
        ("plain.webp", _write_unsigned_webp),
    ):
        path = tmp_path / name
        writer(path)
        payload = jacs_agent.extract_media_signature(str(path))
        assert payload is None, f"{name} returned {payload!r}"


def test_extract_media_signature_raw_payload_flag(tmp_path, jacs_agent):
    """raw_payload=True returns a base64url-style string (no JSON braces)."""
    src = tmp_path / "in.png"
    out = tmp_path / "out.png"
    _write_unsigned_png(src)
    jacs_agent.sign_image(str(src), str(out))

    decoded = jacs_agent.extract_media_signature(str(out))
    raw = jacs_agent.extract_media_signature(str(out), raw_payload=True)

    assert decoded is not None and raw is not None
    assert decoded != raw, "raw_payload should differ from decoded JSON"
    # Decoded JSON starts with '{'; raw base64url should not.
    assert not raw.lstrip().startswith("{"), "raw_payload should be base64url"
