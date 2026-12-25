from __future__ import annotations

import importlib.util
import json
import subprocess
import tempfile
import unittest
from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SCRIPT = ROOT / "scripts" / "verify_recorded_registry_provenance.py"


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

    def test_npm_verifier_installs_without_scripts_then_audits_signatures(self) -> None:
        module = load_module()
        calls: list[list[str]] = []

        def run(command: list[str], cwd: Path, timeout_seconds: int):
            calls.append(command)
            if command[1] == "install":
                package_root = cwd / "node_modules" / "@hai.ai" / "jacs-wasm"
                package_root.mkdir(parents=True)
                (package_root / "package.json").write_text(
                    '{"name":"@hai.ai/jacs-wasm","version":"0.11.4"}',
                    encoding="utf-8",
                )
            return subprocess.CompletedProcess(command, 0, "", "")

        module.verify_npm_release(
            "@hai.ai/jacs-wasm",
            "0.11.4",
            run=run,
            timeout_seconds=17,
        )
        self.assertEqual(calls[0][0:2], ["npm", "install"])
        self.assertIn("--ignore-scripts", calls[0])
        self.assertIn("@hai.ai/jacs-wasm@0.11.4", calls[0])
        self.assertEqual(calls[1], ["npm", "audit", "signatures"])

    def verify_native_release(self, manifest: dict, published: dict[str, str]) -> list[list[str]]:
        """Verify @hai.ai/jacs 0.18.0 against a stand-in npm that serves `published`."""
        calls: list[list[str]] = []

        def run(command: list[str], cwd: Path, timeout_seconds: int):
            calls.append(command)
            specs = command[command.index("--") + 1 :] if "--" in command else []
            for name in (spec.rpartition("@")[0] for spec in specs):
                package_root = cwd / "node_modules" / name
                package_root.mkdir(parents=True)
                found = manifest if name == "@hai.ai/jacs" else {"version": published[name]}
                (package_root / "package.json").write_text(json.dumps({"name": name, **found}))
            return subprocess.CompletedProcess(command, 0, "", "")

        load_module().verify_npm_release("@hai.ai/jacs", "0.18.0", run=run)
        return calls

    def test_every_platform_package_of_a_split_release_is_audited(self) -> None:
        platforms = {f"@hai.ai/jacs-{name}": "0.18.0" for name in ("darwin-arm64", "linux-x64-musl")}
        manifest = {"version": "0.18.0", "optionalDependencies": platforms}
        first, second, audit = self.verify_native_release(manifest, platforms)
        self.assertEqual(first[-1], "@hai.ai/jacs@0.18.0")
        self.assertNotIn("--force", first)
        # npm refuses packages of other platforms without --force.
        self.assertIn("--force", second)
        self.assertIn("--ignore-scripts", second)
        self.assertEqual(second[-2:], [f"{name}@0.18.0" for name in platforms])
        self.assertEqual(audit, ["npm", "audit", "signatures"])

    def test_a_release_with_one_package_needs_no_platform_packages(self) -> None:
        calls = self.verify_native_release({"version": "0.18.0"}, {})
        self.assertEqual([command[1] for command in calls], ["install", "audit"])

    def test_platform_packages_must_have_exactly_the_release_version(self) -> None:
        name = "@hai.ai/jacs-linux-x64-gnu"
        for required, published in (("^0.18.0", "0.18.0"), ("0.17.0", "0.18.0"), ("0.18.0", "0.18.1")):
            manifest = {"version": "0.18.0", "optionalDependencies": {name: required}}
            with self.subTest(required=required, published=published), self.assertRaisesRegex(
                RuntimeError, "depends on|identity mismatch"
            ):
                self.verify_native_release(manifest, {name: published})


if __name__ == "__main__":
    unittest.main()
