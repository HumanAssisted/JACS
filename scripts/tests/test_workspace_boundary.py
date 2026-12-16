"""Mutation checks for the public portable graph and archived build boundary."""

import copy
from contextlib import redirect_stderr, redirect_stdout
import importlib.util
from io import StringIO
from pathlib import Path
import re
import shlex
import tempfile
import tomllib
import unittest
from unittest.mock import patch


ROOT = Path(__file__).resolve().parents[2]
SPEC = importlib.util.spec_from_file_location("workspace_boundary", ROOT / "scripts/check_workspace_boundary.py")
assert SPEC is not None and SPEC.loader is not None
boundary = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(boundary)


class WorkspaceBoundaryTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        archive = self.root / "archive/native"
        (archive / "jacs").mkdir(parents=True)
        (archive / "Cargo.toml").write_text('[workspace]\nmembers = ["jacs"]\n')
        (archive / "jacs/Cargo.toml").write_text('[package]\nname = "jacs"\npublish = true\n')
        self.metadata = {
            "packages": [
                {"id": name, "name": name, "manifest_path": str(self.root / name / "Cargo.toml")}
                for name in sorted(boundary.ACTIVE)
            ],
            "workspace_members": sorted(boundary.ACTIVE),
            "resolve": {"nodes": [{"id": name, "dependencies": []} for name in sorted(boundary.ACTIVE)]},
        }

    def validate(self, metadata=None):
        with patch.object(boundary, "ROOT", self.root):
            return boundary.validate(self.metadata if metadata is None else metadata)

    def add_dependency(self, name, parent="jacs-core", path=None):
        self.metadata["packages"].append({"id": name, "name": name, "manifest_path": path or f"/registry/{name}/Cargo.toml"})
        self.metadata["resolve"]["nodes"].append({"id": name, "dependencies": []})
        next(node for node in self.metadata["resolve"]["nodes"] if node["id"] == parent)["dependencies"].append(name)

    def test_exact_portable_graph_passes(self):
        self.assertEqual(self.validate(), 5)
        self.add_dependency("serde")
        self.assertEqual(self.validate(), 6)

    def test_member_set_cannot_grow_or_shrink(self):
        for members in (sorted(boundary.ACTIVE - {"jacs-mobile"}), sorted(boundary.ACTIVE) + ["serde"]):
            metadata = copy.deepcopy(self.metadata)
            metadata["packages"].append({"id": "serde", "name": "serde", "manifest_path": "/registry/serde/Cargo.toml"})
            metadata["workspace_members"] = members
            with self.subTest(members=members), self.assertRaisesRegex(ValueError, "active workspace"):
                self.validate(metadata)

    def test_transitive_native_dependency_is_rejected(self):
        self.add_dependency("intermediate")
        self.add_dependency("reqwest", parent="intermediate")
        with self.assertRaisesRegex(ValueError, "archived integration.*reqwest"):
            self.validate()

    def test_renamed_archive_package_is_rejected_by_path(self):
        self.add_dependency("renamed-native", path=str(self.root / "archive/native/renamed/Cargo.toml"))
        with self.assertRaisesRegex(ValueError, "archived integration"):
            self.validate()

    def test_core_rejects_provider_behind_shared_dependency_by_package_identity(self):
        self.add_dependency("shared-helper")
        self.add_dependency("renamed-dependency", parent="shared-helper")
        for provider in ("rsa", "pkcs1", "ring", "rustls", "aws-lc-rs", "openssl-sys"):
            with self.subTest(provider=provider):
                self.metadata["packages"][-1]["name"] = provider
                with self.assertRaisesRegex(ValueError, f"jacs-core -> shared-helper -> {provider}"):
                    self.validate()

    def test_native_host_transport_is_allowed_only_outside_the_core_subtree(self):
        self.add_dependency("jsonschema")
        schema = self.metadata["resolve"]["nodes"][-1]
        schema["features"] = ["idna"]
        self.add_dependency("reqwest", parent="jacs-cli")
        self.add_dependency("rustls", parent="reqwest")
        boundary.validate_core(self.metadata)
        for feature in ("resolve-http", "resolve-file", "resolve-async"):
            schema["features"] = ["idna", feature]
            with self.subTest(feature=feature), self.assertRaisesRegex(ValueError, feature):
                boundary.validate_core(self.metadata)
        schema["features"] = ["idna"]
        schema["dependencies"].append("reqwest")
        with self.assertRaisesRegex(ValueError, "jacs-core -> jsonschema -> reqwest"):
            boundary.validate_core(self.metadata)

    def test_native_graph_must_include_the_primitive(self):
        self.metadata["resolve"]["nodes"] = []
        with self.assertRaisesRegex(ValueError, "no resolved jacs-core"):
            boundary.validate_core(self.metadata)

    def test_portable_check_resolves_only_the_active_workspace(self):
        with patch.object(boundary, "resolved_graph", return_value=self.metadata) as resolve:
            with redirect_stdout(StringIO()):
                self.assertEqual(boundary.main([]), 0)
            resolve.assert_called_once_with(ROOT)

    def test_native_check_catches_a_provider_in_each_independent_graph(self):
        clean = copy.deepcopy(self.metadata)
        self.add_dependency("rsa")
        native = ROOT / "archive/native"
        for target in (native, native / "jacs-surrealdb", native / "jacs/examples/observability"):
            def graph(directory):
                return self.metadata if directory == target else clean

            with self.subTest(target=target), patch.object(boundary, "resolved_graph", graph):
                errors = StringIO()
                with redirect_stdout(StringIO()), redirect_stderr(errors):
                    self.assertEqual(boundary.main(["--include-native"]), 1)
                self.assertIn(str(target.relative_to(ROOT)), errors.getvalue())
                self.assertIn("jacs-core -> rsa", errors.getvalue())

    def test_native_check_runs_in_local_and_hosted_policy_gates(self):
        command = "python3 scripts/check_workspace_boundary.py --include-native"
        makefile = (ROOT / "Makefile").read_text()
        check = makefile.split("\ncheck:", 1)[1].split("\n\n", 1)[0]
        self.assertIn(f"\n\t{command}\n", check + "\n")
        workflow = (ROOT / ".github/workflows/security.yml").read_text()
        policy = workflow.split("\n  policy-and-rust:", 1)[1].split("\n  browser-dependencies:", 1)[0]
        self.assertIn(f"        run: {command}", policy.splitlines())

    def test_catalogued_native_package_must_allow_publication(self):
        manifest = self.root / "archive/native/jacs/Cargo.toml"
        for declaration in ("", "publish = true\n"):
            manifest.write_text('[package]\nname = "jacs"\n' + declaration)
            self.assertEqual(self.validate(), 5)
        manifest.write_text('[package]\nname = "jacs"\npublish = false\n')
        with self.assertRaisesRegex(ValueError, "publishing disabled"):
            self.validate()

    def test_standalone_archived_package_cannot_publish(self):
        archive = self.root / "archive/native"
        (archive / "Cargo.toml").write_text('[workspace]\nmembers = ["jacs"]\nexclude = ["standalone"]\n')
        (archive / "standalone").mkdir()
        standalone = archive / "standalone/Cargo.toml"
        standalone.write_text('[package]\nname = "standalone"\npublish = true\n[workspace]\n')
        with self.assertRaisesRegex(ValueError, "uncatalogued"):
            self.validate()
        standalone.write_text('[package]\nname = "standalone"\npublish = false\n[workspace]\n')
        self.assertEqual(self.validate(), 5)

    def test_active_workflow_source_references_exist(self):
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            text = workflow.read_text()
            paths = re.findall(r"uses:\s+\./([^\s]+)", text)
            # Windows source archives add a checkout prefix to these same paths.
            source_text = text.replace("$prefix/", "").replace("$GITHUB_WORKSPACE/", "").replace("${GITHUB_WORKSPACE}/", "")
            paths += re.findall(r"(?<![\w/.-])((?:[\w-]+/)*scripts/[\w/.-]+\.(?:py|sh|mjs))\b", source_text)
            for relative in paths:
                with self.subTest(workflow=workflow.name, source=relative):
                    self.assertTrue((ROOT / relative).is_file(), f"missing workflow source: {relative}")

    def test_native_ci_commands_select_native_workspace_packages(self):
        native = ROOT / "archive/native"
        workspace = tomllib.loads((native / "Cargo.toml").read_text())["workspace"]
        members = {
            tomllib.loads((native / member / "Cargo.toml").read_text())["package"]["name"]
            for member in workspace["members"]
        }
        checked = 0
        for workflow in (ROOT / ".github/workflows").glob("*.yml"):
            for command in re.findall(r"\bcargo (?:build|check|test) [^\n]+", workflow.read_text()):
                tokens = shlex.split(command)
                if "--manifest-path" not in tokens:
                    continue
                manifest = tokens[tokens.index("--manifest-path") + 1]
                if manifest != "archive/native/Cargo.toml":
                    continue
                for index, token in enumerate(tokens[:-1]):
                    if token not in {"-p", "--package"}:
                        continue
                    package = tokens[index + 1]
                    with self.subTest(workflow=workflow.name, command=command, package=package):
                        self.assertIn(package, members, "CI selects a package outside the native workspace")
                    checked += 1
        self.assertGreater(checked, 0, "no native CI package selections were checked")

    def test_compatibility_vectors_exclude_raw_private_keys(self):
        vectors = ROOT / "tests/fixtures/native_compat/wasm_compat"
        self.assertEqual({path.name for path in vectors.iterdir()}, {
            "agreement.json", "agreement.signers.json",
            "canonical_inputs.json", "canonical_outputs.json",
            "ed25519.public.bin", "ed25519.signed.json",
            "pq2025.public.bin", "pq2025.signed.json",
            "mldsa87-ecdsa-p384-sha512.public.bin",
            "mldsa87-ecdsa-p384-sha512.public.pem",
            "mldsa87-ecdsa-p384-sha512.signed.json",
            "mldsa87-ecdsa-p384-sha512.document.json",
            "mldsa87-ecdsa-p384-sha512.argon2id.encrypted.json",
            "argon2id.encrypted.json", "pbkdf2.encrypted.bin",
        })


if __name__ == "__main__":
    unittest.main()
