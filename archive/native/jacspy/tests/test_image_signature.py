"""Image sign/verify/extract tests (PRD §3.2, §4.2, C1). Task 10.

Each test writes one of three embedded 16x16 images, so the suite needs no image
library and commits no binary fixtures.
"""

from __future__ import annotations

import base64
import struct
import zlib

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


def _png_chunk(kind, body):
    data = kind + body
    return struct.pack(">I", len(body)) + data + struct.pack(">I", zlib.crc32(data))


def _exif_orientation(orientation):
    entry = struct.pack(">HHIHH", 0x0112, 3, 1, orientation, 0)
    return _png_chunk(b"eXIf", b"MM\0*\0\0\0\x08\0\x01" + entry + bytes(4))


def _photo(*chunks, size=320):
    """A PNG that can hold a robust signature, with chunks after its header."""
    header = struct.pack(">IIBBBBB", size, size, 8, 2, 0, 0, 0)
    rows = (b"\0" + bytes([200, 100, 50]) * size) * size
    return b"".join(
        [
            b"\x89PNG\r\n\x1a\n",
            _png_chunk(b"IHDR", header),
            *chunks,
            _png_chunk(b"IDAT", zlib.compress(rows)),
            _png_chunk(b"IEND", b""),
        ]
    )


def test_robust_signature_covers_the_orientation_of_a_photo(tmp_path, jacs_agent):
    """Phones store a turned photo as it is, with a note for the viewer."""
    path = tmp_path / "photo.png"
    turned = _exif_orientation(6)
    path.write_bytes(_photo(turned))
    assert jacs_agent.sign_image(str(path), str(path), robust=True).robust is True
    signed = path.read_bytes()
    assert turned in signed

    def check(image, strict=False):
        path.write_bytes(image)
        result = jacs_agent.verify_image(str(path), robust=True, strict=strict)
        return result.status, result.unsigned_display_data, result.missing_display_data

    assert check(signed, strict=True) == ("valid", [], [])
    assert check(signed.replace(turned, b""), strict=True) == ("valid", [], ["orientation"])
    changed = signed.replace(turned, _exif_orientation(3))
    assert check(changed) == ("hash_mismatch", ["orientation"], ["orientation"])

    # Viewers ignore it, so the picture is the signed one.
    assert check(signed + b"more") == ("valid", ["trailing_data"], [])
    status, unsigned, _ = check(signed + b"more", strict=True)
    assert "trailing_data" in status["malformed"]
    assert unsigned == ["trailing_data"]


def test_robust_signature_of_a_very_small_picture(tmp_path):
    """Version 0.17.0 could sign it, but there is no room for what viewers show."""
    from jacs.client import JacsClient

    agent = JacsClient.ephemeral(algorithm="ed25519")
    path = tmp_path / "icon.png"
    for size, expected in ((126, ["orientation", "size"]), (150, [])):
        path.write_bytes(_photo(_exif_orientation(6), size=size))
        assert agent.sign_image(str(path), str(path), robust=True).unsigned_display_data == expected
        result = agent.verify_image(str(path), robust=True)
        named = [name for name in expected if name != "size"]
        assert (result.status, result.unsigned_display_data) == ("valid", named)


def test_robust_jpeg_gets_a_standard_signature(tmp_path, jacs_agent):
    """JPEG compression would destroy a signature in the pixels."""
    path = tmp_path / "in.jpg"
    _write_unsigned_jpeg(path)
    assert jacs_agent.sign_image(str(path), str(path), robust=True).robust is False
    assert jacs_agent.verify_image(str(path), strict=True).status == "valid"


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
