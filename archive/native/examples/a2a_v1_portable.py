"""Offline stock SDK check for a portable scoped ES256 Agent Card."""

import argparse
import base64
import copy
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

from a2a.utils.errors import InvalidParamsError
from a2a.utils.signing import create_signature_verifier
from cryptography.hazmat.primitives.asymmetric import ec
from google.protobuf.json_format import MessageToDict, ParseError
from jwt import PyJWK

from a2a_v1_peer import (
    AgentCard,
    InvalidSignaturesError,
    ParseDict,
    peer_identity,
    require,
    validate_proto_required_fields,
)


def parse(data):
    def unique(pairs):
        result = dict(pairs)
        require(len(result) == len(pairs), "Duplicate JSON member")
        return result

    return json.loads(data.decode("utf-8"), object_pairs_hook=unique)


def encode(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def decode(text):
    data = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    require(encode(data) == text, "Expected canonical base64url")
    return data


def origin(uri):
    url = urlsplit(uri)
    host = url.hostname or ""
    require(
        "." in host and len(host) <= 253 and not host.endswith(".localhost")
        and not host.split(".")[-1].isdigit()
        and all(re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", s) for s in host.split(".")),
        "Expected DNS name",
    )
    base = "https://" + host
    if url.port not in (None, 443):
        require(url.port > 0, "Invalid port")
        base += f":{url.port}"
    require(
        uri == base + url.path and re.fullmatch(r"/[A-Za-z0-9/._~-]*", url.path)
        and "//" not in url.path and not {".", ".."}.intersection(url.path.split("/")),
        "Expected a canonical HTTPS URL",
    )
    return base


P256_ORDER = 0xFFFFFFFF00000000FFFFFFFFFFFFFFFFBCE6FAADA7179E84F3B9CAC2FC632551


def check_profile(wire, kid, uri):
    require(set(wire) == {"capabilities", "defaultInputModes", "defaultOutputModes", "description",
                          "name", "signatures", "skills", "supportedInterfaces", "version"},
            "Unexpected card fields")
    require(all(set(skill) == {"description", "id", "name", "tags"} for skill in wire["skills"]),
            "Unexpected skill fields")
    card = ParseDict(wire, AgentCard(), ignore_unknown_fields=False)
    validate_proto_required_fields(card)
    require(json.dumps(MessageToDict(card), sort_keys=True) == json.dumps(wire, sort_keys=True),
            "SDK changed wire fields")
    interface = wire["supportedInterfaces"][0]
    require(wire["supportedInterfaces"] == [{
        "url": interface["url"], "protocolVersion": "1.0", "protocolBinding": "JSONRPC",
    }] and origin(interface["url"]) == origin(uri), "Unpinned interface")
    caps = wire["capabilities"]
    issuer = caps["extensions"][0]["params"]["jacsId"]
    require(isinstance(issuer, str) and issuer.strip() and caps == {
        "streaming": False, "pushNotifications": False, "extendedAgentCard": False,
        "extensions": [{"uri": "urn:jacs:a2a-scoped-v1", "params": {
            "jacsId": issuer, "jacsVersion": card.version,
            "jacsScopedKid": kid, "agentCardUri": uri,
        }}],
    }, "Invalid scoped card binding")
    require(len(card.signatures) == 1 and set(wire["signatures"][0]) == {"protected", "signature"},
            "Expected a single protected signature")
    entry = card.signatures[0]
    require(parse(decode(entry.protected)) == {"alg": "ES256", "kid": kid, "typ": "JOSE"},
            "Unexpected protected header")
    signature = decode(entry.signature)
    require(len(signature) == 64, "Expected a raw ES256 signature")
    r, s = int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big")
    require(0 < r < P256_ORDER and 0 < s <= P256_ORDER // 2, "Expected canonical low-S ES256")
    return card


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("card", type=Path)
    parser.add_argument("trusted", type=Path)
    parser.add_argument("uri")
    parser.add_argument("scope", choices=["local_only"])
    args = parser.parse_args()
    sdk = peer_identity()
    wire = parse(args.card.read_bytes())
    trust = parse(args.trusted.read_bytes())
    jwk = trust.get("jwk", trust)
    require(
        set(jwk) == {"alg", "kid", "kty", "crv", "x", "y", "use"}
        and jwk["alg"] == "ES256" and jwk["kty"] == "EC" and jwk["crv"] == "P-256"
        and jwk["use"] == "sig" and len(decode(jwk["x"])) == len(decode(jwk["y"])) == 32,
        "Expected a pinned public ES256 JWK",
    )
    public = {field: jwk[field] for field in ("crv", "kty", "x", "y")}
    kid = encode(hashlib.sha256(json.dumps(public, separators=(",", ":")).encode()).digest())
    require(jwk["kid"] == kid, "Unexpected JWK thumbprint")
    if "jwk" in trust:
        require(trust["valid"] is True and trust["kid"] == kid and trust["algorithm"] == "es256"
                and trust["cardUri"] == args.uri and trust["scope"] == args.scope, "Invalid pin")

    # Always return the pinned key. No discovery or profile checks inside the
    # callback, including when testing changed protected headers.
    key = PyJWK.from_dict(jwk, algorithm="ES256")
    official = create_signature_verifier(lambda kid, jku: key, algorithms=["ES256"])
    card = check_profile(wire, kid, args.uri)
    official(card)
    sdk_refused, pin_refused = [], []

    def sdk_rejection(name, value, verifier=official):
        parsed = ParseDict(value, AgentCard(), ignore_unknown_fields=False)
        try:
            verifier(parsed)
        except InvalidSignaturesError:
            sdk_refused.append(name)
        else:
            raise RuntimeError("SDK accepted " + name)

    def local_rejection(name, value):
        try:
            check_profile(value, kid, args.uri)
        except (RuntimeError, ParseError, InvalidParamsError):
            pin_refused.append(name)
        else:
            raise RuntimeError("Profile accepted " + name)

    entry = wire["signatures"][0]

    def changed(**patch):
        return {**wire, "signatures": [{**entry, **patch}]}

    sdk_rejection("tamper", {**wire, "description": wire["description"] + " modified"})
    bits = bytearray(decode(entry["signature"]))
    bits[0] ^= 1
    sdk_rejection("bitflip", changed(signature=encode(bits)))
    raw = decode(entry["signature"])
    high_s = P256_ORDER - int.from_bytes(raw[32:], "big")
    local_rejection("highS", changed(signature=encode(raw[:32] + high_s.to_bytes(32, "big"))))
    other = ec.generate_private_key(ec.SECP256R1()).public_key()
    sdk_rejection("wrongKey", wire, create_signature_verifier(lambda kid, jku: other, ["ES256"]))
    header = parse(decode(entry["protected"]))
    for name, patch in {
        "HS256": {"alg": "HS256"}, "ES384": {"alg": "ES384"}, "none": {"alg": "none"},
        "jku": {"jku": "https://other.example/jwks"}, "jwk": {"jwk": jwk},
    }.items():
        altered = changed(protected=encode(json.dumps({**header, **patch}).encode()))
        if name == "none":
            altered["signatures"][0]["signature"] = ""
        # Test the profile itself. Stale signatures cannot prove SDK header policy.
        local_rejection(name, altered)

    # The unprotected header is outside the signed bytes. Only the profile
    # rejects it, independently of the SDK's successful verification.
    unprotected = changed(header={"jku": "https://other.example/jwks"})
    official(ParseDict(unprotected, AgentCard(), ignore_unknown_fields=False))
    local_rejection("unprotected", unprotected)
    local_rejection("unknownField", {**wire, "unknown": True})
    local_rejection("optionalField", {**wire, "documentationUrl": "https://agent.example/doc"})
    extra_skill = copy.deepcopy(wire)
    extra_skill["skills"][0]["examples"] = ["extra"]
    local_rejection("optionalSkillField", extra_skill)
    local_rejection("padding", changed(protected=entry["protected"] + "="))
    duplicate = '{"alg":"none",' + json.dumps(header)[1:]
    local_rejection("duplicate", changed(protected=encode(duplicate.encode())))
    moved = copy.deepcopy(wire)
    moved["capabilities"]["extensions"][0]["params"]["agentCardUri"] += "/other"
    local_rejection("cardUri", moved)
    print(json.dumps({**sdk, "stockSdkSignatureVerified": True,
                      "sdkRefused": sdk_refused, "pinRefused": pin_refused}))


if __name__ == "__main__":
    main()
