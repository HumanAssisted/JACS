from __future__ import annotations

import contextlib
import importlib.util
import io
import json
import subprocess
import tempfile
import unittest
from collections.abc import Callable
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_recorded_registry_provenance.py"
SPLIT = {"@hai.ai/jacs-darwin-arm64": "0.18.0", "@hai.ai/jacs-linux-x64-musl": "0.18.0"}


def load_module():
    spec = importlib.util.spec_from_file_location(
        "verify_recorded_registry_provenance", SCRIPT
    )
    if spec is None or spec.loader is None:
        raise AssertionError(f"could not import {SCRIPT}")
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


class RecordedRegistryProvenanceTests(unittest.TestCase):
    def test_does_not_select_unpublished_surfaces(self) -> None:
        module = load_module()
        matrix = {
            "artifacts": {
                "python": {"version": None, "status": "source-only-restored"},
                "npm": {"version": None, "status": "source-only-restored"},
                "wasm": {"version": None, "status": "unpublished"},
            }
        }
        self.assertEqual(
            module.recorded_registry_releases(matrix),
            [],
        )

    def test_verifies_each_recorded_release_with_exact_verifier(self) -> None:
        module = load_module()
        calls: list[tuple[str, str]] = []
        matrix = {
            "artifacts": {
                "python": {"version": "0.11.4", "status": "published"},
                "npm": {"version": "0.15.0", "status": "published"},
                "wasm": {"version": "0.11.4", "status": "published"},
            }
        }
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "matrix.json"
            path.write_text(json.dumps(matrix), encoding="utf-8")
            module.verify_recorded_releases(
                path,
                verify_pypi=lambda version: calls.append(("pypi:jacs", version)),
                verify_npm=lambda package, version: calls.append((package, version)),
            )
        self.assertEqual(
            calls,
            [
                ("pypi:jacs", "0.11.4"),
                ("@hai.ai/jacs", "0.15.0"),
                ("@hai.ai/jacs-wasm", "0.11.4"),
            ],
        )

    def verify_npm(
        self,
        manifest: dict,
        *,
        package: str = "@hai.ai/jacs",
        served: dict[str, str] | None = None,
        audit: Callable[[list[dict]], tuple[int, dict]] = lambda verified: (0, {"verified": verified}),
    ) -> list[list[str]]:
        """Verify version 0.18.0 against a stand-in npm; return the commands.

        `served` replaces the version that npm installs for a package, and
        `audit` turns the list of attested packages into npm's answer.
        """
        self.calls: list[list[str]] = []
        manifest = {"name": package, "version": "0.18.0", **manifest}

        def run(command: list[str], cwd: Path, timeout_seconds: int):
            self.calls.append(command)
            self.assertEqual(timeout_seconds, 17)
            status, answer = 0, {}
            if command[1] == "view":
                answer = manifest
            elif command[1] == "install":
                for spec in command[command.index("--") + 1 :]:
                    name, _, version = spec.rpartition("@")
                    installed = manifest if name == package else {"name": name}
                    package_root = cwd / "node_modules" / name
                    package_root.mkdir(parents=True)
                    (package_root / "package.json").write_text(json.dumps(
                        {**installed, "version": (served or {}).get(name, version)}))
            else:
                self.assertEqual(command, [
                    "npm", "audit", "signatures", "--json", "--include-attestations"])
                status, answer = audit([
                    {"name": name, "version": "0.18.0", "attestationBundles": [
                        {"predicateType": "https://github.com/npm/attestation/publish"},
                        {"predicateType": "https://slsa.dev/provenance/v1"}]}
                    for name in (package, *manifest.get("optionalDependencies", {}))])
            return subprocess.CompletedProcess(command, status, json.dumps(answer), "")

        load_module().verify_npm_release(package, "0.18.0", run=run, timeout_seconds=17)
        return self.calls

    def test_a_single_package_is_installed_without_scripts_then_audited(self) -> None:
        for package in ("@hai.ai/jacs", "@hai.ai/jacs-wasm"):
            view, install, audit = self.verify_npm({}, package=package)
            self.assertEqual(view[1], "view")
            self.assertIn("--ignore-scripts", install)
            self.assertNotIn("--force", install)
            self.assertEqual(install[-2:], ["--", f"{package}@0.18.0"])
            self.assertEqual(audit[1:3], ["audit", "signatures"])

    def test_every_platform_package_of_a_split_release_is_audited(self) -> None:
        _view, install, _audit = self.verify_npm({"optionalDependencies": SPLIT})
        self.assertIn("--ignore-scripts", install)
        # npm refuses packages of other platforms without --force.
        self.assertIn("--force", install)
        self.assertEqual(install[install.index("--") + 1 :],
                         [f"{name}@0.18.0" for name in ("@hai.ai/jacs", *SPLIT)])

    def test_nothing_is_installed_if_a_dependency_has_another_name_or_version(self) -> None:
        for name, required in (("@hai.ai/jacs-linux-x64-gnu", "^0.18.0"),
                               ("@hai.ai/jacs-linux-x64-gnu", "0.17.0"),
                               ("@other/jacs-linux-x64-gnu", "0.18.0"), ("other", "0.18.0")):
            with self.subTest(name=name, required=required), self.assertRaisesRegex(ValueError, "depends on"):
                self.verify_npm({"optionalDependencies": {**SPLIT, name: required}})
            self.assertEqual([command[1] for command in self.calls], ["view"])

    def test_the_installed_packages_must_be_the_requested_ones(self) -> None:
        for name in ("@hai.ai/jacs", *SPLIT):
            with self.subTest(name=name), self.assertRaisesRegex(ValueError, f"identity mismatch for {name}@"):
                self.verify_npm({"optionalDependencies": SPLIT}, served={name: "0.18.1"})
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            self.verify_npm({"version": "0.18.1"})

    def test_every_package_needs_a_verified_provenance_attestation(self) -> None:
        for missing in range(len(SPLIT) + 1):
            name = ("@hai.ai/jacs", *SPLIT)[missing]

            def left_out(verified):
                return 0, {"invalid": [], "missing": [], "verified": verified[:missing] + verified[missing + 1:]}

            def only_a_publish_attestation(verified):
                verified[missing]["attestationBundles"].pop()
                return 0, {"verified": verified}

            def another_version(verified):
                verified[missing]["version"] = "0.17.0"
                return 0, {"verified": verified}

            for audit in (left_out, only_a_publish_attestation, another_version):
                with self.subTest(name=name, audit=audit.__name__), self.assertRaisesRegex(
                    RuntimeError, f"no verified provenance attestation for {name} at 0.18.0"
                ):
                    self.verify_npm({"optionalDependencies": SPLIT}, audit=audit)

    def test_a_bad_registry_signature_is_an_error(self) -> None:
        entry = {"name": "@hai.ai/jacs", "version": "0.18.0"}
        for problem in ("invalid", "missing"):
            for status in (0, 1):
                with self.subTest(problem=problem, status=status), self.assertRaisesRegex(
                    RuntimeError, f"{problem}.* signatures: @hai.ai/jacs@0.18.0"
                ):
                    self.verify_npm({}, audit=lambda verified: (status, {problem: [entry], "verified": verified}))
        with self.assertRaisesRegex(RuntimeError, "failed with status 1"):
            self.verify_npm({}, audit=lambda verified: (1, {"verified": verified}))

    def test_a_new_release_is_retried_until_npm_serves_it(self) -> None:
        module = load_module()
        now, attempts = [0.0], []

        def verify(package: str, version: str) -> None:
            attempts.append((package, version))
            now[0] += 20
            if len(attempts) < ready:
                raise RuntimeError("no verified provenance attestation")

        def sleep(seconds: float) -> None:
            now[0] += seconds

        for ready, wait, expected in ((3, 600, 3), (99, 600, 18), (99, 0, 1)):
            now[0] = 0.0
            attempts.clear()
            with self.subTest(ready=ready, wait=wait), contextlib.redirect_stderr(io.StringIO()):
                check = contextlib.nullcontext() if ready == 3 else self.assertRaises(RuntimeError)
                with check:
                    module.verify_new_npm_release(
                        "0.18.0", wait, verify=verify, clock=lambda: now[0], sleep=sleep)
                self.assertEqual(attempts, [("@hai.ai/jacs", "0.18.0")] * expected)
                self.assertLess(now[0], 600 + 20 + 15)

        def wrong(package: str, version: str) -> None:
            attempts.append((package, version))
            raise ValueError("depends on other@1.0.0")

        attempts.clear()
        with self.assertRaises(ValueError):
            module.verify_new_npm_release("0.18.0", 600, verify=wrong, sleep=sleep)
        self.assertEqual(len(attempts), 1)

        attempts.clear()
        with self.assertRaisesRegex(ValueError, "identity mismatch"):
            module.verify_new_npm_release(
                "0.18.0",
                600,
                verify=lambda p, v: (attempts.append((p, v)), self.verify_npm({"version": "0.18.1"})) and None,
                sleep=sleep,
            )
        self.assertEqual(len(attempts), 1)


if __name__ == "__main__":
    unittest.main()
