#!/usr/bin/env python3
"""Verify portable CLI Agent Cards with the two pinned official SDKs."""

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import secrets
import subprocess
import sys
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
PEERS = ROOT / "archive/native/examples"
TEMPLATE = ROOT / "jacs-cli/tests/fixtures/a2a-card.json"
HYBRID = "mldsa87-ecdsa-p384-sha512"


def require(ok, message):
    if not ok:
        raise RuntimeError(message)


def encode(data):
    return base64.urlsafe_b64encode(data).decode().rstrip("=")


def trusted_pq_jwk(public):
    """Pin the root before signing. Do not read key metadata out of the card."""
    jwk = {"alg": "ML-DSA-87", "kty": "AKP",
           "pub": encode(base64.b64decode(public["public_key"], validate=True))}
    required = json.dumps(jwk, sort_keys=True, separators=(",", ":")).encode()
    return dict(jwk, kid=encode(hashlib.sha256(required).digest()), use="sig")


def exercise(binary, work, retire_binary):
    secret = secrets.token_urlsafe(32)
    scoped_secrets = {alg: secrets.token_urlsafe(32) for alg in ("pq2025", "es256")}
    clean = {k: v for k, v in os.environ.items() if not k.startswith("JACS_")}

    def run(*args, unlock=False, reject=None, executable=binary):
        env = dict(clean)
        if unlock:
            if args[:2] == ("a2a", "sign") and "--kid" in args:
                env["JACS_PROTOCOL_KEY_PASSWORD"] = scoped_secrets[args[args.index("--algorithm") + 1]]
            else:
                env["JACS_PRIVATE_KEY_PASSWORD"] = secret
                if args[:2] == ("a2a", "provision"):
                    env["JACS_PROTOCOL_KEY_PASSWORD"] = scoped_secrets[args[args.index("--algorithm") + 1]]
        result = subprocess.run([executable, *map(str, args)], capture_output=True,
                                text=True, input="", env=env, timeout=90)
        require(all(value not in result.stdout + result.stderr for value in (secret, *scoped_secrets.values())),
                "unexpected credential in output")
        if reject:
            require(result.returncode == 1, f"expected refusal: {reject}")
            require(reject in result.stderr, f"expected rejection code: {reject}")
            return
        require(result.returncode == 0, f"CLI failed during {args[:2]}")
        return json.loads(result.stdout)

    direct, hybrid = work / "pq.json", work / "hybrid.json"
    public = run("create", "--output", direct, unlock=True)
    second_pq = work / "second-pq.json"
    run("create", "--output", second_pq, unlock=True)
    hybrid_public = run("create", "--output", hybrid, "--algorithm", HYBRID, unlock=True)
    original = hybrid.read_bytes()
    template = work / "template.json"
    unsigned = json.loads(TEMPLATE.read_bytes())
    unsigned["description"] = 'Return a "café" report • 雪 📄'
    template.write_text(json.dumps(unsigned, ensure_ascii=False), encoding="utf-8")
    routes = {}
    for name, agent, algorithm in [
        ("direct", direct, "pq2025"),
        ("es", hybrid, "es256"),
        ("pq", hybrid, "pq2025"),
    ]:
        uri = f"https://agent.example/{name}/agent-card.json"
        target = ["--agent", agent, "--card-uri", uri, "--algorithm", algorithm]
        if name == "direct":
            jwk = trusted_pq_jwk(public)
            scope, issuer = "direct_root", public
        else:
            scope, issuer = "local_only", hybrid_public
            run("a2a", "sign", *target, "--input", template, unlock=True, reject="ScopeMismatch")
            grant = run("a2a", "provision", *target, "--expires-at", int(time.time()) + 1800, unlock=True)
            require(grant["scope"] == "local_only" and grant["issuerAlgorithm"] == HYBRID,
                    "unexpected grant authority")
            jwk = grant["jwk"]
            target += ["--kid", grant["kid"]]
        pin, wire = work / f"{name}.jwk.json", work / f"{name}.card.json"
        pin.write_text(json.dumps(jwk), encoding="utf-8")
        card = run("a2a", "sign", *target, "--input", template, unlock=True)
        wire.write_text(json.dumps(card), encoding="utf-8")
        verified = run("a2a", "verify", *target, "--input", wire)
        require(verified["valid"] and verified["jwk"] == jwk, "unexpected verified key")
        require(verified["scope"] == scope, "unexpected authority")
        binding = card["capabilities"]["extensions"][0]["params"]
        require(binding["jacsId"] == issuer["agent_id"] and binding["jacsVersion"] == issuer["agent_version"],
                "unexpected issuer")
        other = list(target)
        other[other.index("--agent") + 1] = hybrid if name == "direct" else direct
        run("a2a", "verify", *other, "--input", wire, reject="ScopeMismatch")
        if name == "direct":
            # Matching algorithms alone must never satisfy an issuer pin.
            other[other.index("--agent") + 1] = second_pq
            run("a2a", "verify", *other, "--input", wire, reject="ScopeMismatch")
        else:
            run("a2a", "verify", *target[:-2], "--input", wire, reject="ScopeMismatch")
        peer = ([sys.executable, "-B", PEERS / "a2a_v1_portable.py"] if name == "es"
                else ["node", PEERS / "a2a_v1_sdk/portable.mjs"])
        subprocess.run([*peer, wire, pin, uri, scope], env=clean, check=True, timeout=60)
        pin.write_text(json.dumps(verified), encoding="utf-8")
        subprocess.run([*peer, wire, pin, uri, scope], env=clean, check=True, timeout=60)
        routes[name] = target

    if retire_binary:
        disabled = run("a2a", "capabilities", executable=retire_binary)
        require(not any(disabled["a2a"].values()), "expected an adapter-free CLI")
    run("a2a", "retire", *routes["es"], unlock=True, executable=retire_binary or binary)
    run("a2a", "sign", *routes["es"], "--input", TEMPLATE, unlock=True, reject="KeyRetired")
    run("a2a", "verify", *routes["es"], "--input", work / "es.card.json", reject="KeyRetired")
    run("a2a", "sign", *routes["pq"], "--input", TEMPLATE, unlock=True)
    require(hybrid.read_bytes() == original, "hybrid vault changed during protocol migration")
    print("Scoped ES256 retired. Scoped ML-DSA still works. Hybrid identity unchanged.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--binary", required=True, type=Path)
    parser.add_argument("--retire-binary", type=Path,
                        help="Retire ES256 with a CLI built without any adapters")
    args = parser.parse_args()
    with tempfile.TemporaryDirectory(prefix="jacs-a2a-") as directory:
        exercise(args.binary.resolve(), Path(directory).resolve(), args.retire_binary)
