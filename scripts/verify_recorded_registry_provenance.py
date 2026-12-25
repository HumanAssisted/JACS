#!/usr/bin/env python3
"""Cryptographically reverify recorded PyPI and npm releases."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import tempfile
import time
from collections.abc import Callable
from pathlib import Path

try:
    import verify_pypi_release_attestations as pypi_verifier
    from native_bindings_npm_packages import released_platform_packages
    from release_tag import validate_semver
except ModuleNotFoundError:  # Imported through the scripts namespace in tests.
    from scripts import verify_pypi_release_attestations as pypi_verifier
    from scripts.native_bindings_npm_packages import released_platform_packages
    from scripts.release_tag import validate_semver


MATRIX_LIMIT_BYTES = 1024 * 1024
COMMAND_TIMEOUT_SECONDS = 300
DIAGNOSTIC_LIMIT_CHARS = 4096
NPM_PACKAGES = ("@hai.ai/jacs", "@hai.ai/jacs-wasm")
PROVENANCE = "https://slsa.dev/provenance/v1"


def _run_command(
    command: list[str], cwd: Path, timeout_seconds: int
) -> subprocess.CompletedProcess[str]:
    env = os.environ.copy()
    env.update(
        {
            "npm_config_audit": "false",
            "npm_config_fund": "false",
            "npm_config_ignore_scripts": "true",
            "npm_config_prefer_online": "true",
            "npm_config_update_notifier": "false",
        }
    )
    try:
        return subprocess.run(
            command,
            cwd=cwd,
            env=env,
            check=False,
            capture_output=True,
            text=True,
            timeout=timeout_seconds,
        )
    except subprocess.TimeoutExpired as error:
        raise RuntimeError(f"{' '.join(command[:3])} took over {timeout_seconds} seconds") from error


def _require_success(result: subprocess.CompletedProcess[str], label: str) -> None:
    if result.returncode == 0:
        return
    diagnostic = (result.stderr or result.stdout or "").strip()
    diagnostic = diagnostic[-DIAGNOSTIC_LIMIT_CHARS:]
    suffix = f": {diagnostic}" if diagnostic else ""
    raise RuntimeError(f"{label} failed with status {result.returncode}{suffix}")


def recorded_registry_releases(matrix: object) -> list[tuple[str, str, str]]:
    if not isinstance(matrix, dict) or not isinstance(matrix.get("artifacts"), dict):
        raise ValueError("shipped-artifact matrix must contain an artifacts object")
    artifacts = matrix["artifacts"]
    releases: list[tuple[str, str, str]] = []
    for surface, package in (
        ("python", "jacs"),
        ("npm", "@hai.ai/jacs"),
        ("wasm", "@hai.ai/jacs-wasm"),
    ):
        artifact = artifacts.get(surface)
        if not isinstance(artifact, dict):
            raise ValueError(f"shipped-artifact matrix is missing {surface!r}")
        version = artifact.get("version")
        status = artifact.get("status")
        if version is None or not isinstance(status, str) or not status.startswith(
            "published"
        ):
            continue
        if not isinstance(version, str):
            raise ValueError(f"published {surface} version must be a string")
        validate_semver(version)
        releases.append((surface, package, version))
    return releases


def _require_identity(manifest: object, package: str, version: str) -> dict:
    if (
        not isinstance(manifest, dict)
        or manifest.get("name") != package
        or manifest.get("version") != version
    ):
        raise RuntimeError(f"npm package identity mismatch for {package}@{version}")
    return manifest


def _json(result: subprocess.CompletedProcess[str], label: str) -> dict:
    try:
        value = json.loads(result.stdout)
    except json.JSONDecodeError as error:
        raise RuntimeError(f"{label} returned no JSON") from error
    if not isinstance(value, dict):
        raise RuntimeError(f"{label} returned no JSON object")
    return value


def _require_attestations(
    audit: subprocess.CompletedProcess[str], packages: list[str], version: str
) -> None:
    """Require a verified provenance attestation for every package.

    npm itself reports a package without an attestation only by leaving it out
    of `verified`, and still exits with 0.
    """
    label = f"npm signature audit for {packages[0]}@{version}"
    if audit.returncode != 0 and not audit.stdout.strip():
        _require_success(audit, label)
    report = _json(audit, label)
    for problem, meaning in (("invalid", "invalid"), ("missing", "missing registry")):
        found = [f"{entry['name']}@{entry['version']}" for entry in report.get(problem) or []]
        if found:
            raise RuntimeError(f"{label} found {meaning} signatures: {', '.join(found)}")
    _require_success(audit, label)
    attested = {
        (entry["name"], entry["version"])
        for entry in report.get("verified") or []
        if any(bundle.get("predicateType") == PROVENANCE
               for bundle in entry.get("attestationBundles") or [])
    }
    unattested = [name for name in packages if (name, version) not in attested]
    if unattested:
        raise RuntimeError(
            f"no verified provenance attestation for {', '.join(unattested)} at {version}"
        )


def verify_npm_release(
    package: str,
    version: str,
    *,
    run: Callable[
        [list[str], Path, int], subprocess.CompletedProcess[str]
    ] = _run_command,
    timeout_seconds: int = COMMAND_TIMEOUT_SECONDS,
) -> None:
    if package not in NPM_PACKAGES:
        raise ValueError(f"unsupported npm package: {package!r}")
    validate_semver(version)
    if timeout_seconds < 1:
        raise ValueError("npm verification timeout must be positive")

    with tempfile.TemporaryDirectory(prefix="jacs-npm-provenance-") as directory:
        project = Path(directory)
        (project / "package.json").write_text(
            '{"name":"jacs-provenance-verifier","private":true,"version":"1.0.0"}\n',
            encoding="utf-8",
        )
        # Check what the release names before any of it is installed.
        view = run(
            ["npm", "view", "--json", "--", f"{package}@{version}",
             "name", "version", "optionalDependencies"],
            project,
            timeout_seconds,
        )
        _require_success(view, f"reading {package}@{version}")
        published = _require_identity(_json(view, f"npm view {package}"), package, version)
        platforms = released_platform_packages(published, version)
        packages = [package, *platforms]

        # npm installs the packages of other platforms only with --force.
        install = run(
            ["npm", "install", "--ignore-scripts", "--no-audit", "--no-fund",
             *(["--force"] if platforms else []), "--",
             *(f"{name}@{version}" for name in packages)],
            project,
            timeout_seconds,
        )
        _require_success(install, f"installing {', '.join(packages)} at {version}")
        for name in packages:
            manifest_path = project / "node_modules" / name / "package.json"
            try:
                installed = json.loads(manifest_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as error:
                raise RuntimeError(
                    f"installed {name}@{version} has no readable package manifest"
                ) from error
            _require_identity(installed, name, version)
            if name == package and set(released_platform_packages(installed, version)) != set(platforms):
                raise ValueError(
                    f"{package}@{version} depends on other packages than npm shows for it"
                )

        audit = run(
            ["npm", "audit", "signatures", "--json", "--include-attestations"],
            project,
            timeout_seconds,
        )
        _require_attestations(audit, packages, version)


def verify_new_npm_release(
    version: str,
    wait_seconds: float,
    *,
    verify: Callable[[str, str], None] = verify_npm_release,
    clock: Callable[[], float] = time.monotonic,
    sleep: Callable[[float], None] = time.sleep,
    delay: float = 15,
) -> None:
    """Verify @hai.ai/jacs, and retry as long as npm may still be distributing it.

    A release with wrong names or versions (ValueError) never gets better.
    """
    deadline = clock() + wait_seconds
    while True:
        try:
            return verify("@hai.ai/jacs", version)
        except RuntimeError as error:
            if clock() + delay > deadline:
                raise
            print(f"waiting for npm: {error}", file=sys.stderr, flush=True)
        sleep(delay)


def verify_pypi_release(version: str) -> None:
    metadata = pypi_verifier.fetch_metadata(version)
    pypi_verifier.verify_release(version, metadata)


def _load_matrix(path: Path) -> object:
    with path.open("rb") as matrix_file:
        body = matrix_file.read(MATRIX_LIMIT_BYTES + 1)
    if len(body) > MATRIX_LIMIT_BYTES:
        raise ValueError("shipped-artifact matrix exceeds the size limit")
    return json.loads(body)


def verify_recorded_releases(
    matrix_path: Path,
    *,
    verify_npm: Callable[[str, str], None] = verify_npm_release,
    verify_pypi: Callable[[str], None] = verify_pypi_release,
) -> None:
    releases = recorded_registry_releases(_load_matrix(matrix_path))
    for surface, package, version in releases:
        if surface == "python":
            verify_pypi(version)
        else:
            verify_npm(package, version)
    print(f"Cryptographically reverified {len(releases)} PyPI/npm release(s).")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("matrix", type=Path, nargs="?", help="verify every recorded release")
    source.add_argument("--npm", metavar="VERSION", help="verify one release of @hai.ai/jacs")
    parser.add_argument("--wait", metavar="SECONDS", type=float, default=0,
                        help="with --npm: how long npm may need to serve the whole release")
    args = parser.parse_args()
    try:
        if args.npm is not None:
            verify_new_npm_release(args.npm, args.wait)
            print(f"npm verified the signatures and provenance of @hai.ai/jacs {args.npm}.")
        else:
            verify_recorded_releases(args.matrix)
    except (OSError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
