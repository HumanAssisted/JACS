#!/usr/bin/env python3
"""Enforce the portable product boundary from Cargo's resolved graph."""
import argparse
import json
from collections import deque
from pathlib import Path
import subprocess
import sys
import tomllib
try:
    from release_catalog import CRATE_MANIFESTS
except ModuleNotFoundError:
    from scripts.release_catalog import CRATE_MANIFESTS

ROOT = Path(__file__).resolve().parents[1]
ACTIVE = {"jacs-core", "jacs-wasm", "jacs-mobile", "jacs-mcp", "jacs-cli"}
FORBIDDEN = {
    "jacs", "jacs-binding-core", "jacs-media", "jacs-duckdb", "jacs-redb",
    "jacs-postgresql", "jacs-surrealdb", "object_store", "reqwest", "mail-parser",
    "hickory-resolver", "sqlx", "duckdb", "surrealdb", "keyring",
    "opentelemetry-otlp",
}

# Native hosts can use transport and platform providers. Cargo unifies
# dependency features, so checking jacs-core's manifest alone cannot tell
# whether those providers have become reachable from the primitive.
CORE_FORBIDDEN = FORBIDDEN | {
    "rsa", "pkcs1", "aws-lc-rs", "aws-lc-sys", "aws-lc-fips-sys",
    "ring", "openssl", "openssl-sys", "native-tls", "rustls", "webauthn-rs",
}


def validate_core(metadata):
    """Follow package IDs, including renamed, target-specific and build edges."""
    names = {p["id"]: p["name"] for p in metadata["packages"]}
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    pending = deque((key, ("jacs-core",)) for key in nodes if names[key] == "jacs-core")
    if not pending:
        raise ValueError("no resolved jacs-core package to check")
    seen = set()
    while pending:
        key, path = pending.popleft()
        if key in seen:
            continue
        seen.add(key)
        node = nodes[key]
        if names[key] in CORE_FORBIDDEN:
            raise ValueError(f"forbidden dependency reachable from core: {' -> '.join(path)}")
        if names[key] == "jsonschema":
            io = {"resolve-http", "resolve-file", "resolve-async"} & set(node["features"])
            if io:
                raise ValueError(f"implicit schema I/O in {' -> '.join(path)}: {sorted(io)}")
        pending.extend((dep, (*path, names[dep])) for dep in node["dependencies"])


def validate(metadata):
    packages = {p["id"]: p for p in metadata["packages"]}
    members = {packages[i]["name"] for i in metadata["workspace_members"]}
    if members != ACTIVE:
        raise ValueError(f"active workspace must be {sorted(ACTIVE)}, got {sorted(members)}")
    nodes = {n["id"]: n for n in metadata["resolve"]["nodes"]}
    todo = list(metadata["workspace_members"])
    seen = set()
    while todo:
        key = todo.pop()
        if key in seen:
            continue
        seen.add(key)
        package = packages[key]
        if package["name"] in FORBIDDEN or "archive/native" in package["manifest_path"]:
            raise ValueError(f"archived integration reached from active graph: {package['name']}")
        todo.extend(nodes[key]["dependencies"])
    validate_core(metadata)
    archive = ROOT / "archive/native/Cargo.toml"
    manifest = tomllib.loads(archive.read_text())
    for relative in manifest["workspace"]["members"] + manifest["workspace"].get("exclude", []):
        package = tomllib.loads((archive.parent / relative / "Cargo.toml").read_text())["package"]
        manifest_path = f"archive/native/{relative}/Cargo.toml"
        expected = CRATE_MANIFESTS.get(package["name"])
        if expected == manifest_path:
            if package.get("publish") is False:
                raise ValueError(f"release catalog package has publishing disabled: {relative}")
        elif package.get("publish") is not False:
            raise ValueError(f"uncatalogued example/integration cannot be published: {relative}")
    return len(seen)


def resolved_graph(directory):
    result = subprocess.run(
        ["cargo", "metadata", "--locked", "--all-features", "--format-version", "1"],
        cwd=directory, check=True, capture_output=True, text=True,
    )
    return json.loads(result.stdout)


def validate_native():
    native = ROOT / "archive/native"
    workspace = tomllib.loads((native / "Cargo.toml").read_text())["workspace"]
    # Excluded packages have independent locks and unify features separately.
    for relative in ["", *workspace.get("exclude", [])]:
        directory = native / relative
        try:
            validate_core(resolved_graph(directory))
        except ValueError as error:
            raise ValueError(f"{directory.relative_to(ROOT)}: {error}") from error
        print(f"OK: {directory.relative_to(ROOT)} preserves the core dependency boundary")


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--include-native", action="store_true",
                        help="also inspect core in each native workspace and standalone graph")
    args = parser.parse_args(argv)
    try:
        count = validate(resolved_graph(ROOT))
        if args.include_native:
            validate_native()
    except (ValueError, KeyError, OSError, subprocess.CalledProcessError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        if isinstance(error, subprocess.CalledProcessError):
            print(error.stderr, file=sys.stderr)
        return 1
    print(f"OK: five active crates, {count} resolved packages, no archived integrations")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
