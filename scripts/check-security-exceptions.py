#!/usr/bin/env python3
"""Fail closed when temporary advisory assumptions or deadlines drift."""

from __future__ import annotations

import datetime as dt
import hashlib
import subprocess
import re
import sys
import tomllib
from pathlib import Path

try:
    from third_party_license_policy import load_reviewed_license_clarifications
except ModuleNotFoundError:  # Imported through the scripts namespace in tests.
    from scripts.third_party_license_policy import (
        load_reviewed_license_clarifications,
    )


ROOT = Path(__file__).resolve().parents[1]
ADVISORY_PATTERN = re.compile(
    r"(?:(?:RUSTSEC|PYSEC)-\d{4}-\d{3,4}|GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2})"
)
WORKFLOW_IGNORE_PATTERN = re.compile(
    r"--ignore(?:-vuln)?\s+((?:(?:RUSTSEC|PYSEC)-\d{4}-\d{3,4}|GHSA-[a-z0-9]{4}(?:-[a-z0-9]{4}){2}))"
)
NOTICE_SHA256_PATTERN = re.compile(
    r"^Cargo license file SHA-256: ([0-9a-f]{64})$", re.MULTILINE
)
NOTICE_CARGO_DENY_HASH_PATTERN = re.compile(
    r"^Cargo-deny normalized XXH32: 0x([0-9a-f]{8})$", re.MULTILINE
)
NOTICE_LICENSE_FILE_PATTERN = re.compile(
    r"^License source path: ([^\r\n]+)$", re.MULTILINE
)
NOTICE_PACKAGE_PATTERN = re.compile(r"^  - ([A-Za-z0-9_-]+) [^\r\n]+$", re.MULTILINE)

BLOCKING_IGNORES = {
    "RUSTSEC-2023-0071",
}
# Unmaintained chrono (RUSTSEC-2026-0543) is the only advisory the portable graph
# may ignore. It is dated in SECURITY_AUDIT.md and bound to these exact parents:
# rmcp 3.12 dropped chrono; removing it now needs jacs-core's API to move off it.
ACTIVE_IGNORES = {"RUSTSEC-2026-0543"}
ACTIVE_CHRONO_PARENTS = {"jacs-core"}
DOCUMENTED_EXCEPTIONS = BLOCKING_IGNORES | ACTIVE_IGNORES | {
    "RUSTSEC-2023-0089",
    "RUSTSEC-2025-0141",
    "RUSTSEC-2026-0542",
}
# atomic-polyfill remains a tracked whole-lock cargo-audit warning, but is not
# in cargo-deny's selected graph. Do not restore its stale ignore there.
CARGO_DENY_IGNORES = BLOCKING_IGNORES | ACTIVE_IGNORES | {
    "RUSTSEC-2025-0141",
    "RUSTSEC-2026-0542",
}
# Exact parents of the unmaintained crates behind the chrono and humantime
# dispositions, per lockfile. A new parent is a new exposure. An empty set means
# the crate must stay out of that lock: the mobile bindgen and wasmtimer audits
# share the root deny.toml, so its chrono ignore would otherwise cover them too.
MAINTENANCE_PARENTS = {
    ("Cargo.lock", "chrono"): ACTIVE_CHRONO_PARENTS,
    ("tools/jacs-mobile-bindgen/Cargo.lock", "chrono"): set(),
    ("archive/native/jacs-surrealdb/vendor/wasmtimer/Cargo.lock", "chrono"): set(),
    ("Cargo.lock", "humantime"): set(),
    ("archive/native/Cargo.lock", "humantime"): {"object_store"},
    ("archive/native/jacs-surrealdb/Cargo.lock", "humantime"): {"object_store", "surrealdb-rpc"},
    ("archive/native/jacs-surrealdb/vendor/object_store/Cargo.lock", "humantime"): {"object_store"},
    ("archive/native/jacs/examples/observability/Cargo.lock", "humantime"): {"object_store"},
}


SURREAL_BACKEND_SHA256 = "06bf7503532266d231bf3f6abccb081b839cb8bbe76cff094a98e5170093d3fa"
# SURREAL_BACKEND_SHA256 binds the JACS facade's code. Its version follows the
# coordinated source version, so the chain names the local (path) facade package.
SURREAL_FACADE = ("jacs-surrealdb", "local facade")
SURREAL_REVIEWED_CHAIN = {
    ("rsa", "0.9.10"): {("jsonwebtoken", "11.1.0")},
    ("jsonwebtoken", "11.1.0"): {("surrealdb-core", "4.1.0"), ("surrealdb-expr", "4.1.0")},
    ("surrealdb-core", "4.1.0"): {("surrealdb-engine-local", "4.1.0")},
    ("surrealdb-expr", "4.1.0"): {
        ("surrealdb-catalog", "4.1.0"), ("surrealdb-core", "4.1.0"),
        ("surrealdb-datastore", "4.1.0"), ("surrealdb-idx", "4.1.0"),
        ("surrealdb-runtime", "4.1.0"),
    },
    ("surrealdb-engine-local", "4.1.0"): {("surrealdb", "4.1.0")},
    ("surrealdb", "4.1.0"): {SURREAL_FACADE},
}


def dependency_name(dependency: str | dict) -> str:
    if isinstance(dependency, dict):
        return str(dependency["name"])
    # Cargo.lock disambiguates duplicate versions as `name version`; package
    # names themselves never contain whitespace.
    return dependency.split()[0]


def lock_parents(path: Path, dependency: str) -> set[str]:
    with path.open("rb") as handle:
        lock = tomllib.load(handle)
    return {
        package["name"]
        for package in lock.get("package", [])
        if any(
            dependency_name(candidate) == dependency
            for candidate in package.get("dependencies", [])
        )
    }


def lock_package_versions(path: Path, package_name: str) -> set[str]:
    with path.open("rb") as handle:
        lock = tomllib.load(handle)
    return {
        package["version"]
        for package in lock.get("package", [])
        if package.get("name") == package_name
    }


def documented_deadlines(markdown: str) -> dict[str, dt.date]:
    deadlines: dict[str, dt.date] = {}
    for line in markdown.splitlines():
        advisories = ADVISORY_PATTERN.findall(line)
        if not advisories:
            continue
        cells = [cell.strip() for cell in line.strip().strip("|").split("|")]
        if not cells:
            continue
        try:
            deadline = dt.date.fromisoformat(cells[-1])
        except ValueError:
            continue
        for advisory in advisories:
            deadlines[advisory] = deadline
    return deadlines


def require_unexpired(
    deadlines: dict[str, dt.date],
    required: set[str],
    *,
    today: dt.date | None = None,
) -> None:
    today = today or dt.date.today()
    missing = required - deadlines.keys()
    if missing:
        raise ValueError(
            "security exceptions lack documented review deadlines: "
            + ", ".join(sorted(missing))
        )
    expired = {
        advisory: deadlines[advisory]
        for advisory in required
        if deadlines[advisory] < today
    }
    if expired:
        details = ", ".join(
            f"{advisory} ({deadline.isoformat()})"
            for advisory, deadline in sorted(expired.items())
        )
        raise ValueError(f"security exception review deadline expired: {details}")


def require_exact_parents(path: Path, dependency: str, expected: set[str]) -> None:
    actual = lock_parents(path, dependency)
    if actual != expected:
        raise ValueError(
            f"{path.relative_to(ROOT)} reachability for {dependency!r} changed: "
            f"expected parents {sorted(expected)}, got {sorted(actual)}"
        )


def require_no_package(path: Path, package_name: str) -> None:
    """Prove a lockfile contains neither a package entry nor any edge to it."""
    versions = lock_package_versions(path, package_name)
    if versions:
        try:
            display = path.relative_to(ROOT)
        except ValueError:
            display = path
        raise ValueError(
            f"{display} must not contain package {package_name!r}, found versions {sorted(versions)}"
        )
    require_exact_parents(path, package_name, set())


NATIVE_REVIEWED_RSA_VERSION = "0.10.0"
NATIVE_REVIEWED_RSA_PARENTS = {("crypto-glue", "0.2.3")}


def require_native_rsa_disposition(lock: dict) -> None:
    """Pin the single deprecated native transitive RSA entry and parent edge."""
    packages = lock.get("package", [])
    rsa_packages = [p for p in packages if p.get("name") == "rsa"]
    versions = {p["version"] for p in rsa_packages}
    if len(rsa_packages) != 1 or versions != {NATIVE_REVIEWED_RSA_VERSION}:
        raise ValueError(
            "Native lock RSA dependency version drift "
            f"(expected single rsa {NATIVE_REVIEWED_RSA_VERSION}, got {sorted(versions)})"
        )
    allowed_refs = {"rsa", f"rsa {NATIVE_REVIEWED_RSA_VERSION}"}
    actual_parents: set[tuple[str, str]] = set()
    for pkg in packages:
        rsa_deps = [
            dep
            for dep in pkg.get("dependencies", [])
            if dependency_name(dep) == "rsa"
        ]
        if not rsa_deps:
            continue
        for dep in rsa_deps:
            if isinstance(dep, dict):
                dep_ref = (
                    f"{dep['name']} {dep['version']}"
                    if "version" in dep
                    else str(dep["name"])
                )
            else:
                dep_ref = dep
            if dep_ref not in allowed_refs:
                raise ValueError(
                    f"Native lock unexpected RSA dependency edge {dep_ref!r} "
                    f"from {pkg['name']} {pkg['version']}"
                )
        actual_parents.add((pkg["name"], pkg["version"]))
    if actual_parents != NATIVE_REVIEWED_RSA_PARENTS:
        raise ValueError(
            "Native lock RSA parent drift: "
            f"expected {sorted(NATIVE_REVIEWED_RSA_PARENTS)}, got {sorted(actual_parents)}"
        )


def require_maintenance_parents(root: Path = ROOT) -> None:
    for (lock, dependency), expected in MAINTENANCE_PARENTS.items():
        require_exact_parents(root / lock, dependency, expected)


def require_all_features_cargo_deny(text: str, source: str) -> None:
    """Reject incomplete graphs and misplaced check-only cargo-deny options."""

    logical_lines = re.sub(r"\\\s*\n\s*", " ", text).splitlines()
    for line_number, line in enumerate(logical_lines, start=1):
        command = line.strip()
        if command.startswith("#") or "cargo deny" not in command:
            continue
        if " check " in f" {command} " and "--all-features" not in command:
            raise ValueError(
                f"{source}:{line_number} cargo-deny must audit all features"
            )
        if " check " in f" {command} ":
            before_check = command.split(" check ", 1)[0]
            if re.search(r"(?:^|\s)(?:--config(?:=|\s|$)|-c(?:\s|$))", before_check):
                raise ValueError(
                    f"{source}:{line_number} cargo-deny --config must follow check"
                )


def require_no_active_exceptions(policy: dict, reviewed: dict) -> None:
    """The portable graph's only exception is the dated ACTIVE_IGNORES set.

    License exceptions, clarifications and any other advisory ignore stay
    forbidden. Ignores must be plain advisory IDs, exactly ACTIVE_IGNORES.
    """
    ignores = policy.get("advisories", {}).get("ignore", [])
    if not all(isinstance(entry, str) for entry in ignores) or set(ignores) != ACTIVE_IGNORES:
        raise ValueError(
            "active portable graph advisories.ignore must be exactly "
            f"{sorted(ACTIVE_IGNORES)}, got {ignores!r}"
        )
    for section, key in (("licenses", "exceptions"), ("licenses", "clarify")):
        if policy.get(section, {}).get(key, []):
            raise ValueError(f"active portable graph must not contain {section}.{key}")
    if reviewed:
        raise ValueError("active portable graph must not contain reviewed license clarifications")


def require_surreal_crypto_disposition(lock: dict, backend: bytes, native_graphs: dict[str, str]) -> None:
    if hashlib.sha256(backend).hexdigest() != SURREAL_BACKEND_SHA256:
        raise ValueError("SurrealDB reviewed backend source changed; renew crypto reachability review")
    packages = lock["package"]
    identities = {(p["name"], p["version"]) for p in packages}
    for name, reviewed_versions in (
        ("crypto-bigint", {"0.7.12"}), ("rsa", {"0.9.10"}),
    ):
        versions = {p["version"] for p in packages if p["name"] == name}
        if versions != reviewed_versions:
            raise ValueError(f"SurrealDB reviewed crypto version drift for {name}: {sorted(versions)}")
    # A registry release at the same version lacks our reviewed backport.
    jwt = [p for p in packages if p["name"] == "jsonwebtoken"]
    if len(jwt) != 1 or "source" in jwt[0]:
        raise ValueError("SurrealDB must use the local JWT backport")
    facades = [p for p in packages if p["name"] == SURREAL_FACADE[0] and "source" not in p]
    if len(facades) != 1:
        raise ValueError("SurrealDB lock must contain exactly one local JACS facade package")
    facade = (facades[0]["name"], facades[0]["version"])
    for identity, expected_parents in SURREAL_REVIEWED_CHAIN.items():
        expected_parents = {facade if parent == SURREAL_FACADE else parent for parent in expected_parents}
        if identity not in identities:
            raise ValueError(f"SurrealDB reviewed crypto version drift: {identity}")
        name, version = identity
        duplicate = sum(p["name"] == name for p in packages) > 1
        reference = f"{name} {version}" if duplicate else name
        actual = {
            (p["name"], p["version"]) for p in packages
            if reference in p.get("dependencies", [])
        }
        if actual != expected_parents:
            raise ValueError(f"SurrealDB reviewed crypto parent drift for {identity}: {sorted(actual)}")
    for target, graph in native_graphs.items():
        if re.search(r"rsa v0\.9\.10", graph):
            raise ValueError(f"SurrealDB reviewed crypto reached native target {target}")
    if set(native_graphs) != {"x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"}:
        raise ValueError("SurrealDB native target review coverage changed")


def surreal_native_graphs() -> dict[str, str]:
    result = {}
    for target in ("x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc"):
        completed = subprocess.run(
            ["cargo", "tree", "--locked", "--all-features", "--manifest-path",
             "archive/native/jacs-surrealdb/Cargo.toml", "--target", target,
             "--prefix", "none", "--format", "{p}"],
            cwd=ROOT, check=True, capture_output=True, text=True,
        )
        result[target] = completed.stdout
    return result


def require_archive_scoped_workflow_ignores(text: str) -> None:
    """An archived advisory waiver must never suppress an active audit."""
    # Join shell continuations so a waiver on the following line remains
    # associated with the exact audit command and manifest being reviewed.
    logical_lines = re.sub(r"\\\s*\n\s*", " ", text).splitlines()
    for line in logical_lines:
        if not WORKFLOW_IGNORE_PATTERN.search(line):
            continue
        if not re.fullmatch(
            r"\s*(?:run:\s*)?cargo audit --file archive/native/jacs-surrealdb/"
            r"(?:vendor/jsonwebtoken/)?Cargo\.lock"
            r"\s+--ignore RUSTSEC-2023-0071\s*", line
        ):
            raise ValueError("workflow advisory ignores must be scoped to the archived SurrealDB lock or its reviewed JWT test lock")


def notice_license_sources(
    notice_text: str,
) -> dict[str, set[tuple[str, int, str]]]:
    """Map file-licensed packages to the exact path/hash rendered in notices."""

    sources: dict[str, set[tuple[str, int, str]]] = {}
    separator = "-------------------------------------------------------------------------------"
    for block in notice_text.split(separator):
        if "Cargo license file SHA-256:" not in block:
            continue
        sha256_match = NOTICE_SHA256_PATTERN.search(block)
        if sha256_match is None:
            raise ValueError("generated notice has an invalid Cargo license SHA-256")
        hash_match = NOTICE_CARGO_DENY_HASH_PATTERN.search(block)
        path_match = NOTICE_LICENSE_FILE_PATTERN.search(block)
        if hash_match is None or path_match is None:
            raise ValueError(
                "generated notice license source lacks cargo-deny path/hash coverage"
            )
        package_section = block.split("License text (", maxsplit=1)[0]
        package_names = NOTICE_PACKAGE_PATTERN.findall(package_section)
        if not package_names:
            raise ValueError("generated notice license source has no package")
        source = (
            path_match.group(1),
            int(hash_match.group(1), 16),
            sha256_match.group(1),
        )
        for package_name in package_names:
            sources.setdefault(package_name, set()).add(source)
    return sources


def require_source_bound_license_clarifications(
    clarifications: list[dict],
    notice_text: str,
    reviewed: dict[str, dict[str, object]],
) -> None:
    """Bind cargo-deny names/expressions/sources to reviewed strong digests."""

    notice_sources = notice_license_sources(notice_text)
    clarifications_by_name: dict[str, dict] = {}
    for clarification in clarifications:
        name = clarification.get("name")
        if not isinstance(name, str) or not name:
            raise ValueError("cargo-deny clarification has an invalid name")
        if name in clarifications_by_name:
            raise ValueError(f"cargo-deny clarification {name!r} is duplicated")
        clarifications_by_name[name] = clarification

    if set(clarifications_by_name) != set(reviewed):
        raise ValueError(
            "cargo-deny clarification name set differs from reviewed contract: "
            f"configured {sorted(clarifications_by_name)}, reviewed {sorted(reviewed)}"
        )

    for name, clarification in clarifications_by_name.items():
        reviewed_entry = reviewed[name]
        reviewed_expression = reviewed_entry.get("expression")
        if clarification.get("expression") != reviewed_expression:
            raise ValueError(
                f"cargo-deny clarification {name!r} differs from reviewed expression "
                f"{reviewed_expression!r}"
            )
        license_files = clarification.get("license-files")
        if not isinstance(license_files, list) or not license_files:
            raise ValueError(
                f"cargo-deny clarification {name!r} must have non-empty license-files"
            )
        configured_sources: set[tuple[str, int]] = set()
        for license_file in license_files:
            if not isinstance(license_file, dict) or set(license_file) != {
                "path",
                "hash",
            }:
                raise ValueError(
                    f"cargo-deny clarification {name!r} license-files must contain "
                    "only path and hash"
                )
            path = license_file["path"]
            digest = license_file["hash"]
            if not isinstance(path, str) or not path:
                raise ValueError(
                    f"cargo-deny clarification {name!r} has an invalid license path"
                )
            if (
                isinstance(digest, bool)
                or not isinstance(digest, int)
                or not 0 <= digest <= 0xFFFFFFFF
            ):
                raise ValueError(
                    f"cargo-deny clarification {name!r} has an invalid license hash"
                )
            source = (path, digest)
            if source in configured_sources:
                raise ValueError(
                    f"cargo-deny clarification {name!r} repeats a license source"
                )
            configured_sources.add(source)

        reviewed_sources = reviewed_entry.get("sources")
        if not isinstance(reviewed_sources, set) or not reviewed_sources:
            raise ValueError(f"reviewed clarification {name!r} has no license sources")
        reviewed_cargo_sources = {
            (path, digest) for path, digest, _sha256 in reviewed_sources
        }
        if configured_sources != reviewed_cargo_sources:
            raise ValueError(
                f"cargo-deny clarification {name!r} notice source mismatch: "
                f"expected {sorted(reviewed_cargo_sources)}, "
                f"got {sorted(configured_sources)}"
            )
        if notice_sources.get(name) != reviewed_sources:
            raise ValueError(
                f"cargo-deny clarification {name!r} notice source mismatch: "
                f"expected {sorted(reviewed_sources)}, "
                f"got {sorted(notice_sources.get(name, set()))}"
            )


def require_object_store_s3_isolation(manifest: dict) -> None:
    """Require cloud XML parsing to stay behind JACS's explicit `s3` feature."""

    dependency_tables = []
    root_dependency = manifest.get("dependencies", {}).get("object_store")
    if root_dependency is not None:
        dependency_tables.append(root_dependency)
    for target in manifest.get("target", {}).values():
        target_dependency = target.get("dependencies", {}).get("object_store")
        if target_dependency is not None:
            dependency_tables.append(target_dependency)

    if len(dependency_tables) != 1 or not isinstance(dependency_tables[0], dict):
        raise ValueError("jacs object_store dependency must use an explicit table")
    dependency = dependency_tables[0]
    if dependency.get("default-features") is not False:
        raise ValueError("jacs object_store must disable default features")

    base_features = dependency.get("features", [])
    if base_features != ["fs"]:
        raise ValueError(
            "jacs object_store base features must be exactly ['fs']; "
            f"got {base_features!r}"
        )

    features = manifest.get("features", {})
    default_features = features.get("default", [])
    if "s3" in default_features:
        raise ValueError("s3 must not appear in the default feature set")
    if features.get("s3") != ["object_store/aws"]:
        raise ValueError("the s3 feature must enable exactly ['object_store/aws']")
    if features.get("s3-tests") != ["s3"]:
        raise ValueError("s3-tests must transitively enable the s3 feature")


def main() -> int:
    try:
        archive = ROOT / "archive/native"
        audit_text = (archive / "SECURITY_AUDIT.md").read_text()
        deadlines = documented_deadlines(audit_text)
        require_unexpired(deadlines, DOCUMENTED_EXCEPTIONS)

        workflow_text = (ROOT / ".github/workflows/security.yml").read_text()
        require_archive_scoped_workflow_ignores(workflow_text)
        workflow_ignores = set(WORKFLOW_IGNORE_PATTERN.findall(workflow_text))
        if workflow_ignores != BLOCKING_IGNORES:
            raise ValueError(
                "security workflow ignore set drifted: "
                f"expected {sorted(BLOCKING_IGNORES)}, got {sorted(workflow_ignores)}"
            )
        require_all_features_cargo_deny(workflow_text, ".github/workflows/security.yml")
        rust_workflow_text = (ROOT / ".github/workflows/rust.yml").read_text()
        require_all_features_cargo_deny(
            rust_workflow_text, ".github/workflows/rust.yml"
        )

        with (ROOT / "deny.toml").open("rb") as handle:
            active_deny = tomllib.load(handle)
        active_reviewed = load_reviewed_license_clarifications(
            ROOT / "scripts/third_party_license_clarifications.toml"
        )
        require_no_active_exceptions(active_deny, active_reviewed)
        require_source_bound_license_clarifications(
            active_deny.get("licenses", {}).get("clarify", []),
            (ROOT / "THIRD-PARTY-NOTICES").read_text(encoding="utf-8"),
            active_reviewed,
        )
        with (archive / "deny.toml").open("rb") as handle:
            deny = tomllib.load(handle)
        deny_ignores = set(deny.get("advisories", {}).get("ignore", []))
        if deny_ignores != CARGO_DENY_IGNORES:
            raise ValueError(
                "cargo-deny ignore set drifted: "
                f"expected {sorted(CARGO_DENY_IGNORES)}, got {sorted(deny_ignores)}"
            )
        require_source_bound_license_clarifications(
            deny.get("licenses", {}).get("clarify", []),
            (archive / "THIRD-PARTY-NOTICES").read_text(encoding="utf-8"),
            load_reviewed_license_clarifications(
                archive / "scripts/third_party_license_clarifications.toml"
            ),
        )

        with (archive / "jacs/Cargo.toml").open("rb") as handle:
            jacs_manifest = tomllib.load(handle)
        require_object_store_s3_isolation(jacs_manifest)

        # These parent sets are the machine-checked reachability assumptions
        # behind the human dispositions in SECURITY_AUDIT.md. Any new parent
        # is a new exposure and blocks CI until reviewed explicitly.
        require_exact_parents(archive / "Cargo.lock", "quick-xml", {"object_store"})
        require_exact_parents(ROOT / "Cargo.lock", "quick-xml", set())
        # The chrono and humantime ignores cover only these parents; a new one
        # is a new exposure and blocks CI until reviewed.
        require_maintenance_parents()
        # Standalone-lock exceptions must never silently broaden into the
        # primary workspace graph merely because deny.toml is shared.
        for standalone_only in (
            "rsa",
            "atomic-polyfill",
            "bincode",
        ):
            require_no_package(ROOT / "Cargo.lock", standalone_only)
        # Enforce strict RSA dependency containment across every remaining lock:
        # - Portable core, mobile bindgen, observability, wasmtimer, and object_store
        #   must contain zero `rsa` package entries and zero edges to `rsa`.
        # - `archive/native/Cargo.lock` may contain `rsa 0.10.0` ONLY through
        #   `crypto-glue 0.2.3` (unconditional upstream dependency of `webauthn-rs 0.6.2`,
        #   deprecated for upstream removal; JACS rejects RSA WebAuthn credentials at runtime).
        require_no_package(ROOT / "tools/jacs-mobile-bindgen/Cargo.lock", "rsa")
        require_no_package(archive / "jacs/examples/observability/Cargo.lock", "rsa")
        require_no_package(archive / "jacs-surrealdb/vendor/wasmtimer/Cargo.lock", "rsa")
        require_exact_parents(archive / "Cargo.lock", "rsa", {"crypto-glue"})
        with (archive / "Cargo.lock").open("rb") as handle:
            native_lock = tomllib.load(handle)
        require_native_rsa_disposition(native_lock)
        require_exact_parents(
            archive / "jacs-surrealdb/Cargo.lock", "rsa", {"jsonwebtoken"}
        )
        # The vendored JWT regression suite signs public upstream fixtures.
        # Its RSA disposition shares the existing owner/deadline, and must
        # not admit a second parent or broaden into the other vendor lock.
        require_exact_parents(
            archive / "jacs-surrealdb/vendor/jsonwebtoken/Cargo.lock", "rsa", {"jsonwebtoken"}
        )
        require_no_package(archive / "jacs-surrealdb/vendor/object_store/Cargo.lock", "rsa")
        require_exact_parents(
            archive / "jacs-surrealdb/Cargo.lock", "atomic-polyfill", {"heapless"}
        )
        require_exact_parents(
            archive / "jacs-surrealdb/Cargo.lock", "bincode", {"surrealmx"}
        )
        with (archive / "jacs-surrealdb/Cargo.lock").open("rb") as handle:
            surreal_lock = tomllib.load(handle)
        require_surreal_crypto_disposition(
            surreal_lock, (archive / "jacs-surrealdb/src/lib.rs").read_bytes(),
            surreal_native_graphs(),
        )
        with (archive / "jacs-surrealdb/vendor/jsonwebtoken/Cargo.lock").open("rb") as handle:
            jwt_lock = tomllib.load(handle)
        if {p["version"] for p in jwt_lock["package"] if p["name"] == "rsa"} != {"0.9.10"}:
            raise ValueError("JWT test lock RSA exception version drift")

    except (OSError, KeyError, subprocess.CalledProcessError, tomllib.TOMLDecodeError, ValueError) as error:
        print(f"ERROR: {error}", file=sys.stderr)
        return 1

    print(
        "OK: advisory deadlines, ignore sets, source-bound license clarifications, "
        "optional S3 isolation, and reachability assumptions validated"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
