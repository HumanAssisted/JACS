from __future__ import annotations

import copy
import datetime as dt
import importlib.util
import hashlib
import json
import re
import tempfile
import tomllib
import unittest
from pathlib import Path
from unittest import mock

SCRIPT = Path(__file__).resolve().parents[1] / "check-security-exceptions.py"
SPEC = importlib.util.spec_from_file_location("check_security_exceptions", SCRIPT)
assert SPEC is not None and SPEC.loader is not None
security_exceptions = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(security_exceptions)
ROOT = SCRIPT.parents[1] / "archive/native"
REVIEWED_CLARIFICATIONS = ROOT / "scripts/third_party_license_clarifications.toml"


class SecurityExceptionPolicyTests(unittest.TestCase):
    def test_vendor_sources_and_patches_match_reviewed_provenance(self) -> None:
        vendor = ROOT / "jacs-surrealdb/vendor"
        provenance = json.loads((vendor / "provenance.json").read_text())
        for package in provenance["packages"]:
            with self.subTest(package=package["name"]):
                patch = (vendor / package["patch_file"]).read_bytes()
                self.assertEqual(hashlib.sha256(patch).hexdigest(), package["patch_sha256"])
                for name, digest in package["source_files_sha256"].items():
                    source = (vendor / package["name"] / name).read_bytes()
                    self.assertEqual(hashlib.sha256(source).hexdigest(), digest, name)

    def test_timer_backport_removes_pin_utils_from_both_locked_graphs(self) -> None:
        for relative in ("Cargo.lock", "vendor/wasmtimer/Cargo.lock"):
            with self.subTest(lock=relative):
                lock = tomllib.loads((ROOT / "jacs-surrealdb" / relative).read_text())
                self.assertNotIn("pin-utils", {p["name"] for p in lock["package"]})

    def test_active_graph_exception_contract_matches_policy(self) -> None:
        active = SCRIPT.parents[1]
        policy = tomllib.loads((active / "deny.toml").read_text())
        reviewed = security_exceptions.load_reviewed_license_clarifications(
            active / "scripts/third_party_license_clarifications.toml"
        )
        security_exceptions.require_no_active_exceptions(policy, reviewed)

    def test_active_graph_allows_only_the_dated_chrono_ignore(self) -> None:
        allowed = {"advisories": {"ignore": ["RUSTSEC-2026-0543"]}}
        security_exceptions.require_no_active_exceptions(allowed, {})
        for ignores in (
            [],
            ["unexpected"],
            ["RUSTSEC-2026-0543", "RUSTSEC-2099-9999"],
            [{"id": "RUSTSEC-2026-0543", "reason": "table form hides the ID"}],
        ):
            with self.subTest(ignores=ignores):
                with self.assertRaisesRegex(ValueError, "advisories.ignore must be exactly"):
                    security_exceptions.require_no_active_exceptions(
                        {"advisories": {"ignore": ignores}}, {}
                    )

    def test_active_graph_rejects_license_exception_surfaces(self) -> None:
        allowed_advisories = {"ignore": ["RUSTSEC-2026-0543"]}
        for key in ("exceptions", "clarify"):
            with self.subTest(key=key):
                with self.assertRaisesRegex(ValueError, f"must not contain licenses.{key}"):
                    security_exceptions.require_no_active_exceptions(
                        {"advisories": allowed_advisories, "licenses": {key: ["unexpected"]}}, {}
                    )
        with self.assertRaisesRegex(ValueError, "reviewed license"):
            security_exceptions.require_no_active_exceptions(
                {"advisories": allowed_advisories}, {"unexpected": {}}
            )

    def test_portable_chrono_ignore_is_bound_to_its_reviewed_parents(self) -> None:
        active = SCRIPT.parents[1]
        security_exceptions.require_exact_parents(
            active / "Cargo.lock", "chrono", security_exceptions.ACTIVE_CHRONO_PARENTS
        )
        parents = sorted(security_exceptions.ACTIVE_CHRONO_PARENTS) + ["new-parent"]
        lock = '\nversion = 4\n[[package]]\nname = "chrono"\nversion = "0.4.45"\n' + "".join(
            f'[[package]]\nname = "{name}"\nversion = "1.0.0"\ndependencies = ["chrono"]\n'
            for name in parents
        )
        with tempfile.TemporaryDirectory(dir=active) as directory:
            path = Path(directory) / "Cargo.lock"
            path.write_text(lock)
            with self.assertRaisesRegex(ValueError, "reachability for 'chrono' changed"):
                security_exceptions.require_exact_parents(
                    path, "chrono", security_exceptions.ACTIVE_CHRONO_PARENTS
                )
            with mock.patch.dict(
                security_exceptions.MAINTENANCE_PARENTS,
                {("Cargo.lock", "chrono"): security_exceptions.ACTIVE_CHRONO_PARENTS},
                clear=True,
            ):
                with self.assertRaisesRegex(ValueError, "reachability for 'chrono' changed"):
                    security_exceptions.require_maintenance_parents(Path(directory))

    def test_every_root_config_deny_run_pins_chrono(self) -> None:
        """The root deny.toml's chrono ignore reaches every run that shares it."""
        active = SCRIPT.parents[1]
        security_exceptions.require_maintenance_parents()
        workflow = (active / ".github/workflows/security.yml").read_text()
        root_config_locks = set()
        for line in workflow.splitlines():
            if "cargo deny" not in line or "--config archive/native/deny.toml" in line:
                continue
            manifest = re.search(r"--manifest-path (\S+)/Cargo\.toml", line)
            root_config_locks.add(f"{manifest.group(1)}/Cargo.lock" if manifest else "Cargo.lock")
        pinned = {
            lock for lock, crate in security_exceptions.MAINTENANCE_PARENTS if crate == "chrono"
        }
        self.assertEqual(root_config_locks, pinned)

    def test_workflow_waiver_is_bound_to_exact_archived_lock(self) -> None:
        valid = "cargo audit --file archive/native/jacs-surrealdb/Cargo.lock \\\n  --ignore RUSTSEC-2023-0071"
        security_exceptions.require_archive_scoped_workflow_ignores(valid)
        vendor_valid = valid.replace("jacs-surrealdb/Cargo.lock", "jacs-surrealdb/vendor/jsonwebtoken/Cargo.lock")
        security_exceptions.require_archive_scoped_workflow_ignores(vendor_valid)
        for invalid in (
            valid.replace("archive/native/jacs-surrealdb/Cargo.lock", "Cargo.lock"),
            valid.replace("archive/native/jacs-surrealdb/Cargo.lock", "archive/native/Cargo.lock"),
            "cargo audit --ignore RUSTSEC-2023-0071",
            valid + "; cargo audit --ignore RUSTSEC-2023-0071",
            valid.replace("RUSTSEC-2023-0071", "RUSTSEC-2099-9999"),
            vendor_valid.replace("vendor/jsonwebtoken", "vendor/object_store"),
            vendor_valid.replace("vendor/jsonwebtoken", "vendor/another-jwt"),
            vendor_valid + " --ignore RUSTSEC-2099-9999",
        ):
            with self.subTest(command=invalid):
                with self.assertRaisesRegex(ValueError, "archived SurrealDB lock"):
                    security_exceptions.require_archive_scoped_workflow_ignores(invalid)

    def test_surreal_crypto_disposition_rejects_source_graph_and_version_drift(self) -> None:
        lock = tomllib.loads((ROOT / "jacs-surrealdb/Cargo.lock").read_text())
        source = (ROOT / "jacs-surrealdb/src/lib.rs").read_bytes()
        graphs = {target: "jacs-surrealdb v0.15.0" for target in (
            "x86_64-unknown-linux-gnu", "aarch64-apple-darwin", "x86_64-pc-windows-msvc",
        )}
        security_exceptions.require_surreal_crypto_disposition(lock, source, graphs)
        with self.assertRaisesRegex(ValueError, "source changed"):
            security_exceptions.require_surreal_crypto_disposition(lock, source + b"// auth added", graphs)
        for target in graphs:
            changed = dict(graphs)
            changed[target] += "\nrsa v0.9.10"
            with self.assertRaisesRegex(ValueError, "reached native"):
                security_exceptions.require_surreal_crypto_disposition(lock, source, changed)
        changed = copy.deepcopy(lock)
        changed["package"].append({"name": "new-auth", "version": "1.0.0", "dependencies": ["rsa"]})
        with self.assertRaisesRegex(ValueError, "parent drift"):
            security_exceptions.require_surreal_crypto_disposition(changed, source, graphs)
        changed = copy.deepcopy(lock)
        next(p for p in changed["package"] if p["name"] == "jsonwebtoken")["source"] = (
            "registry+https://github.com/rust-lang/crates.io-index")
        with self.assertRaisesRegex(ValueError, "local JWT backport"):
            security_exceptions.require_surreal_crypto_disposition(changed, source, graphs)
        # The facade's own version follows releases; it must remain the local path package.
        changed = copy.deepcopy(lock)
        next(p for p in changed["package"] if p["name"] == "jacs-surrealdb")["version"] = "9.9.9"
        security_exceptions.require_surreal_crypto_disposition(changed, source, graphs)
        changed = copy.deepcopy(lock)
        next(p for p in changed["package"] if p["name"] == "jacs-surrealdb")["source"] = (
            "registry+https://github.com/rust-lang/crates.io-index")
        with self.assertRaisesRegex(ValueError, "local JACS facade"):
            security_exceptions.require_surreal_crypto_disposition(changed, source, graphs)
        changed = copy.deepcopy(lock)
        changed["package"].append({"name": "jacs-surrealdb", "version": "0.1.0",
                                   "source": "registry+https://github.com/rust-lang/crates.io-index",
                                   "dependencies": ["surrealdb"]})
        with self.assertRaisesRegex(ValueError, "parent drift"):
            security_exceptions.require_surreal_crypto_disposition(changed, source, graphs)
        changed = copy.deepcopy(lock)
        next(p for p in changed["package"] if p["name"] == "rsa")["version"] = "0.9.11"
        with self.assertRaisesRegex(ValueError, "version drift"):
            security_exceptions.require_surreal_crypto_disposition(changed, source, graphs)
        for name, version in (("crypto-bigint", "0.6.0"), ("rsa", "0.8.2")):
            changed = copy.deepcopy(lock)
            changed["package"].append({"name": name, "version": version})
            changed_graphs = dict(graphs)
            changed_graphs["x86_64-unknown-linux-gnu"] += f"\n{name} v{version}"
            with self.assertRaisesRegex(ValueError, "version drift"):
                security_exceptions.require_surreal_crypto_disposition(changed, source, changed_graphs)

    @staticmethod
    def notice_source(
        *,
        name: str = "file-only",
        path: str = "LICENSE",
        cargo_deny_hash: int = 0x12345678,
        sha256: str = "a" * 64,
    ) -> str:
        return f"""Cargo license file SHA-256: {sha256}
Cargo-deny normalized XXH32: 0x{cargo_deny_hash:08x}
License source path: {path}
Used by 1 package(s):

  - {name} 1.2.3

License text (the SHA-256 above identifies the source bytes):
"""

    @staticmethod
    def reviewed_source() -> dict[str, dict[str, object]]:
        return {
            "file-only": {
                "expression": "MIT",
                "sources": {("LICENSE", 0x12345678, "a" * 64)},
            }
        }

    def test_file_only_dependency_licenses_are_source_bound(self) -> None:
        with (ROOT / "deny.toml").open("rb") as handle:
            policy = tomllib.load(handle)
        clarifications = {
            item["name"]: item["expression"] for item in policy["licenses"]["clarify"]
        }

        self.assertEqual(clarifications["surrealdb-collections"], "BUSL-1.1")
        self.assertEqual(clarifications["surrealdb-strand"], "BUSL-1.1")
        self.assertEqual(clarifications["tokio-tungstenite-wasm"], "MIT")
        reviewed = security_exceptions.load_reviewed_license_clarifications(
            REVIEWED_CLARIFICATIONS
        )
        security_exceptions.require_source_bound_license_clarifications(
            policy["licenses"]["clarify"],
            (ROOT / "THIRD-PARTY-NOTICES").read_text(encoding="utf-8"),
            reviewed,
        )
        self.assertEqual(set(clarifications), set(reviewed))
        self.assertIn("ring", reviewed)

    def test_license_clarification_rejects_empty_license_files(self) -> None:
        clarification = {
            "name": "file-only",
            "expression": "MIT",
            "license-files": [],
        }

        with self.assertRaisesRegex(ValueError, "license-files"):
            security_exceptions.require_source_bound_license_clarifications(
                [clarification], self.notice_source(), self.reviewed_source()
            )

    def test_license_clarification_requires_exact_notice_path_and_hash(self) -> None:
        for license_file in (
            {"path": "COPYING", "hash": 0x12345678},
            {"path": "LICENSE", "hash": 0x87654321},
        ):
            with self.subTest(license_file=license_file):
                clarification = {
                    "name": "file-only",
                    "expression": "MIT",
                    "license-files": [license_file],
                }
                with self.assertRaisesRegex(ValueError, "notice source"):
                    security_exceptions.require_source_bound_license_clarifications(
                        [clarification], self.notice_source(), self.reviewed_source()
                    )

    def test_license_clarification_accepts_exact_notice_path_and_hash(self) -> None:
        clarification = {
            "name": "file-only",
            "expression": "MIT",
            "license-files": [{"path": "LICENSE", "hash": 0x12345678}],
        }

        security_exceptions.require_source_bound_license_clarifications(
            [clarification], self.notice_source(), self.reviewed_source()
        )

    def test_license_clarification_rejects_reviewed_expression_mutation(self) -> None:
        clarification = {
            "name": "file-only",
            "expression": "Apache-2.0",
            "license-files": [{"path": "LICENSE", "hash": 0x12345678}],
        }

        with self.assertRaisesRegex(ValueError, "reviewed expression"):
            security_exceptions.require_source_bound_license_clarifications(
                [clarification], self.notice_source(), self.reviewed_source()
            )

    def test_license_clarification_rejects_notice_sha256_mutation(self) -> None:
        clarification = {
            "name": "file-only",
            "expression": "MIT",
            "license-files": [{"path": "LICENSE", "hash": 0x12345678}],
        }

        with self.assertRaisesRegex(ValueError, "notice source"):
            security_exceptions.require_source_bound_license_clarifications(
                [clarification],
                self.notice_source(sha256="b" * 64),
                self.reviewed_source(),
            )

    def test_license_clarification_rejects_missing_reviewed_name(self) -> None:
        clarification = {
            "name": "file-only",
            "expression": "MIT",
            "license-files": [{"path": "LICENSE", "hash": 0x12345678}],
        }
        reviewed = copy.deepcopy(self.reviewed_source())
        reviewed["unexpected"] = reviewed.pop("file-only")

        with self.assertRaisesRegex(ValueError, "name set"):
            security_exceptions.require_source_bound_license_clarifications(
                [clarification], self.notice_source(), reviewed
            )

    def test_cargo_deny_gate_requires_all_features(self) -> None:
        workflow = """
        run: |
          cargo deny check advisories
          cargo deny --all-features check licenses
        """

        with self.assertRaisesRegex(ValueError, "all features"):
            security_exceptions.require_all_features_cargo_deny(
                workflow, "workflow.yml"
            )

    def test_cargo_deny_gate_accepts_all_features(self) -> None:
        workflow = """
        run: |
          cargo deny --all-features check advisories
          cargo deny --all-features check licenses
        """

        security_exceptions.require_all_features_cargo_deny(workflow, "workflow.yml")

    def test_cargo_deny_rejects_config_before_check(self) -> None:
        for option in ["--config archive/native/deny.toml", "--config=archive/native/deny.toml", "-c archive/native/deny.toml"]:
            with self.subTest(option=option):
                command = f"cargo deny --manifest-path archive/native/jacs-surrealdb/Cargo.toml {option} --all-features check advisories licenses"
                with self.assertRaisesRegex(ValueError, "--config must follow check"):
                    security_exceptions.require_all_features_cargo_deny(command, "workflow.yml")

    def test_cargo_deny_accepts_config_after_check(self) -> None:
        for manifest in ["jacs-surrealdb", "jacs/examples/observability"]:
            with self.subTest(manifest=manifest):
                command = f"cargo deny --manifest-path archive/native/{manifest}/Cargo.toml --all-features check --config archive/native/deny.toml advisories licenses"
                security_exceptions.require_all_features_cargo_deny(command, "workflow.yml")

    def test_cargo_deny_checks_config_across_shell_continuations(self) -> None:
        command = "cargo deny --all-features --config archive/native/deny.toml \\\n  check advisories licenses"
        with self.assertRaisesRegex(ValueError, "--config must follow check"):
            security_exceptions.require_all_features_cargo_deny(command, "workflow.yml")

    def test_object_store_s3_isolation_accepts_opt_in_cloud_features(self) -> None:
        manifest = {
            "dependencies": {
                "object_store": {
                    "version": "0.14.0",
                    "default-features": False,
                    "features": ["fs"],
                }
            },
            "features": {
                "default": ["sqlite"],
                "s3": ["object_store/aws"],
                "s3-tests": ["s3"],
            },
        }

        security_exceptions.require_object_store_s3_isolation(manifest)

    def test_object_store_s3_isolation_accepts_target_scoped_dependency(self) -> None:
        manifest = {
            "target": {
                'cfg(not(target_arch = "wasm32"))': {
                    "dependencies": {
                        "object_store": {
                            "version": "0.14.0",
                            "default-features": False,
                            "features": ["fs"],
                        }
                    }
                }
            },
            "features": {
                "default": ["sqlite"],
                "s3": ["object_store/aws"],
                "s3-tests": ["s3"],
            },
        }

        security_exceptions.require_object_store_s3_isolation(manifest)

    def test_object_store_s3_isolation_rejects_cloud_features_in_base_dependency(
        self,
    ) -> None:
        manifest = {
            "dependencies": {
                "object_store": {
                    "version": "0.14.0",
                    "default-features": False,
                    "features": ["fs", "aws"],
                }
            },
            "features": {
                "default": ["sqlite"],
                "s3": ["object_store/aws"],
                "s3-tests": ["s3"],
            },
        }

        with self.assertRaisesRegex(ValueError, "base features"):
            security_exceptions.require_object_store_s3_isolation(manifest)

    def test_object_store_s3_isolation_rejects_default_s3_feature(self) -> None:
        manifest = {
            "dependencies": {
                "object_store": {
                    "version": "0.14.0",
                    "default-features": False,
                    "features": ["fs"],
                }
            },
            "features": {
                "default": ["sqlite", "s3"],
                "s3": ["object_store/aws"],
                "s3-tests": ["s3"],
            },
        }

        with self.assertRaisesRegex(ValueError, "default feature set"):
            security_exceptions.require_object_store_s3_isolation(manifest)

    def test_object_store_s3_isolation_rejects_unbound_test_feature(self) -> None:
        manifest = {
            "dependencies": {
                "object_store": {
                    "version": "0.14.0",
                    "default-features": False,
                    "features": ["fs"],
                }
            },
            "features": {
                "default": ["sqlite"],
                "s3": ["object_store/aws"],
                "s3-tests": [],
            },
        }

        with self.assertRaisesRegex(ValueError, "s3-tests"):
            security_exceptions.require_object_store_s3_isolation(manifest)

    def test_lock_parents_are_reported_exactly(self) -> None:
        lock = """
version = 4
[[package]]
name = "vulnerable"
version = "1.0.0"
[[package]]
name = "expected-parent"
version = "2.0.0"
dependencies = ["vulnerable"]
"""
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "Cargo.lock"
            path.write_text(lock)
            self.assertEqual(
                security_exceptions.lock_parents(path, "vulnerable"),
                {"expected-parent"},
            )

    def test_expired_review_deadline_is_rejected(self) -> None:
        markdown = "| RUSTSEC-2099-0001 | surface | disposition | owner | 2026-01-01 |"
        deadlines = security_exceptions.documented_deadlines(markdown)
        with self.assertRaises(ValueError):
            security_exceptions.require_unexpired(
                deadlines,
                {"RUSTSEC-2099-0001"},
                today=dt.date(2026, 1, 2),
            )

    def test_rsa_crate_is_contained_to_reviewed_external_parents_only(self) -> None:
        for zero_rsa_lock in (
            security_exceptions.ROOT / "Cargo.lock",
            security_exceptions.ROOT / "tools/jacs-mobile-bindgen/Cargo.lock",
            ROOT / "jacs/examples/observability/Cargo.lock",
            ROOT / "jacs-surrealdb/vendor/wasmtimer/Cargo.lock",
            ROOT / "jacs-surrealdb/vendor/object_store/Cargo.lock",
        ):
            security_exceptions.require_no_package(zero_rsa_lock, "rsa")
        with (ROOT / "Cargo.lock").open("rb") as handle:
            native_lock = tomllib.load(handle)
        security_exceptions.require_native_rsa_disposition(native_lock)

    def test_require_no_package_rejects_unreferenced_rsa_package_entry(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            lock_path = Path(tmpdir) / "Cargo.lock"
            lock_path.write_text(
                'version = 4\n\n'
                '[[package]]\n'
                'name = "rsa"\n'
                'version = "0.10.0"\n',
                encoding="utf-8",
            )
            with self.assertRaisesRegex(ValueError, "must not contain package 'rsa'"):
                security_exceptions.require_no_package(lock_path, "rsa")

    def test_require_native_rsa_disposition_rejects_parent_or_version_drift(self) -> None:
        valid_lock = {
            "package": [
                {"name": "rsa", "version": "0.10.0"},
                {"name": "crypto-glue", "version": "0.2.3", "dependencies": ["rsa"]},
            ]
        }
        security_exceptions.require_native_rsa_disposition(valid_lock)

        parent_version_drift = {
            "package": [
                {"name": "rsa", "version": "0.10.0"},
                {"name": "crypto-glue", "version": "0.2.4", "dependencies": ["rsa"]},
            ]
        }
        with self.assertRaisesRegex(ValueError, "parent drift"):
            security_exceptions.require_native_rsa_disposition(parent_version_drift)

        extra_parent = {
            "package": [
                {"name": "rsa", "version": "0.10.0"},
                {"name": "crypto-glue", "version": "0.2.3", "dependencies": ["rsa"]},
                {"name": "rogue", "version": "1.0.0", "dependencies": ["rsa"]},
            ]
        }
        with self.assertRaisesRegex(ValueError, "parent drift"):
            security_exceptions.require_native_rsa_disposition(extra_parent)

        wrong_edge_version = {
            "package": [
                {"name": "rsa", "version": "0.10.0"},
                {"name": "crypto-glue", "version": "0.2.3", "dependencies": ["rsa 0.9.10"]},
            ]
        }
        with self.assertRaisesRegex(ValueError, "unexpected RSA dependency edge"):
            security_exceptions.require_native_rsa_disposition(wrong_edge_version)

        rsa_version_drift = {
            "package": [
                {"name": "rsa", "version": "0.10.1"},
                {"name": "crypto-glue", "version": "0.2.3", "dependencies": ["rsa"]},
            ]
        }
        with self.assertRaisesRegex(ValueError, "version drift"):
            security_exceptions.require_native_rsa_disposition(rsa_version_drift)


if __name__ == "__main__":
    unittest.main()
