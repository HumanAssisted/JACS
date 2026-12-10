"""Rust publication gates fail before upload when candidate evidence changes."""

from __future__ import annotations

import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tarfile
import tempfile
import tomllib
import unittest
from unittest import mock

try:
    import rust_release as release
except ModuleNotFoundError:
    from scripts import rust_release as release


class RustReleaseTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def write(self, relative, text):
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        return path

    def candidate(self, *, publishable=True):
        lock = self.write("source/Cargo.lock", "version = 4\n")
        self.write("candidate.json", json.dumps({
            "version": "0.15.0", "publishable": publishable,
            "crates": list(release.CRATES), "candidate_lock_sha256": release.sha256(lock),
        }))
        archive = self.write("archives/jacs-core-0.15.0.crate", "reviewed candidate")
        self.write("checksums.json", json.dumps({archive.name: release.sha256(archive)}))
        repacked = self.write("cargo/package/jacs-core-0.15.0.crate", "reviewed candidate")
        return archive, repacked

    def archive(self, *, missing=(), unexpected=None, overrides=None):
        archive = self.root / "candidate.crate"
        contents = {
            "Cargo.toml": '[package]\nname="jacs-core"\nversion="0.15.0"\n',
            "Cargo.lock": "version = 4\n", "LICENSE-APACHE": "Apache license",
            "THIRD-PARTY-NOTICES": "dependency notices",
        }
        contents.update(overrides or {})
        with tarfile.open(archive, "w:gz") as bundle:
            for name, value in contents.items():
                if name in missing:
                    continue
                raw = value.encode()
                entry = tarfile.TarInfo("jacs-core-0.15.0/" + name)
                entry.size = len(raw)
                bundle.addfile(entry, io.BytesIO(raw))
            if unexpected:
                entry = tarfile.TarInfo(unexpected)
                bundle.addfile(entry, io.BytesIO())
        return archive

    def test_real_catalog_has_valid_publish_order_and_registry_dependency_versions(self):
        version = tomllib.loads((release.ROOT / "jacs-core/Cargo.toml").read_text())["package"]["version"]
        release.validate_sources(release.ROOT, version)

    def test_dependency_alias_preserves_package_identity_and_path(self):
        catalog = {"core": "core/Cargo.toml", "compat": "native/compat/Cargo.toml"}
        self.write(catalog["core"], '[package]\nname="core"\nversion="0.15.0"\n')
        manifest = self.write(catalog["compat"], '[package]\nname="compat"\nversion="0.15.0"\n'
                              '[dependencies]\nold_name={package="core",version="0.15.0",path="../../core"}\n')
        with mock.patch.object(release, "CRATE_MANIFESTS", catalog):
            release.validate_sources(self.root, "0.15.0")
            original = manifest.read_text()
            for old, new, reason in (("../../core", "../../wrong", "path mismatch"),
                                     ('version="0.15.0",', '', "registry version")):
                with self.subTest(reason=reason):
                    manifest.write_text(original.replace(old, new))
                    with self.assertRaisesRegex(ValueError, reason):
                        release.validate_sources(self.root, "0.15.0")

    def test_conflicting_reviewed_registry_checksums_fail_before_fetch(self):
        for index, relative in enumerate(release.SOURCE_LOCKS):
            self.write(relative, 'version=4\n[[package]]\nname="external"\nversion="1.0.0"\n'
                       'source="registry+https://example.invalid"\n' + f'checksum="{index}"\n')
        with mock.patch.object(release, "run") as runner:
            with self.assertRaisesRegex(ValueError, "inconsistent source checksums"):
                release.vendor_reviewed_dependencies(self.root, self.root)
            runner.assert_not_called()

    def test_unpublished_overrides_fail_before_staging_or_fetching(self):
        for origin in ('source="git+https://example.invalid/fix?rev=abc#abc"\n', ''):
            for affected in release.SOURCE_LOCKS:
                with self.subTest(origin=origin, lock=affected):
                    for relative in release.SOURCE_LOCKS:
                        self.write(relative, 'version=4\n')
                    self.write(affected, 'version=4\n[[package]]\nname="fixed-parser"\n'
                               'version="1.0.0"\n' + origin)
                    output = self.root / "candidate"
                    # Every reviewed lock is gated when all catalogued crates are released.
                    with mock.patch.object(release, "HELD_CRATES", {}), mock.patch.object(
                        release, "CRATES", tuple(release.CRATE_MANIFESTS),
                    ), mock.patch.object(release, "validate_sources"), mock.patch.object(release, "run") as runner:
                        with self.assertRaisesRegex(ValueError, "source-only dependencies.*fixed-parser"):
                            release.prepare(self.root, output, "0.15.0", allow_dirty=True)
                        runner.assert_not_called()
                    self.assertFalse(output.exists())

    def test_staged_source_overrides_cannot_package_or_publish(self):
        for action in ("package", "publish"):
            with self.subTest(action=action):
                self.candidate()
                lock = self.write("source/Cargo.lock", 'version=4\n[[package]]\nname="fixed-parser"\n'
                                  'version="1.0.0"\nsource="git+https://example.invalid/fix?rev=abc#abc"\n')
                state_path = self.root / "candidate.json"
                state = json.loads(state_path.read_text())
                state["candidate_lock_sha256"] = release.sha256(lock)
                state_path.write_text(json.dumps(state))
                with mock.patch.object(release.subprocess, "run") as runner, mock.patch.object(
                    release, "fetch_exact_version_checksum",
                ) as registry:
                    with self.assertRaisesRegex(ValueError, "source-only dependencies.*fixed-parser"):
                        if action == "package":
                            release.package_all(self.root)
                        else:
                            release.publish_one(self.root, "jacs-core")
                    runner.assert_not_called()
                    registry.assert_not_called()

    def test_vendor_fetch_is_locked_but_can_populate_a_fresh_ci_cache(self):
        for relative in release.SOURCE_LOCKS:
            self.write(relative, "version=4\n")
            self.write(str(Path(relative).with_name("Cargo.toml")), "[workspace]\n")
        with mock.patch.object(release, "HELD_CRATES", {}), mock.patch.object(
            release, "run", return_value="[source]\n",
        ) as runner:
            allowed, config = release.vendor_reviewed_dependencies(self.root, self.root)
        command = runner.call_args.args[0]
        self.assertIn("--locked", command)
        self.assertNotIn("--offline", command)
        self.assertEqual(command.count("--sync"), 2)
        self.assertFalse(allowed)
        self.assertEqual(config.read_text(), "[source]\n")

    def test_held_backend_lock_is_neither_read_nor_vendored(self):
        for relative in release.WORKSPACE_LOCKS:
            self.write(relative, "version=4\n")
            self.write(str(Path(relative).with_name("Cargo.toml")), "[workspace]\n")
        held_manifest = "archive/native/jacs-surrealdb/Cargo.toml"
        # Not TOML: reading the held lock at all would fail this test.
        self.write("archive/native/jacs-surrealdb/Cargo.lock", "not toml [")
        manifest = self.write(held_manifest, '[package]\nname="jacs-surrealdb"\nversion="0.15.0"\n')
        original = manifest.read_bytes()
        with mock.patch.object(release, "HELD_CRATES", {"jacs-surrealdb": "fixture"}), mock.patch.object(
            release, "run", return_value="[source]\n",
        ) as runner:
            self.assertEqual(release.release_locks(), release.WORKSPACE_LOCKS)
            release.vendor_reviewed_dependencies(self.root, self.root)
        command = runner.call_args.args[0]
        self.assertEqual(command.count("--sync"), 1)
        self.assertNotIn(held_manifest, command)
        self.assertEqual(manifest.read_bytes(), original)

    def test_catalog_release_set_excludes_held_crates_and_their_own_locks(self):
        self.assertEqual(list(release.release_manifests()), list(release.CRATES))
        for name in release.HELD_CRATES:
            self.assertNotIn(name, release.CRATES)
            lock = release.STANDALONE_LOCKS.get(release.CRATE_MANIFESTS[name])
            if lock is not None:
                self.assertNotIn(lock, release.release_locks())

    def test_release_order_must_match_catalog_before_reading_sources(self):
        with mock.patch.object(release, "CRATES", tuple(reversed(release.CRATES))):
            with self.assertRaisesRegex(ValueError, "catalog without held crates"):
                release.prepare(self.root, self.root / "candidate", "0.16.0")
        self.assertFalse((self.root / "candidate").exists())

    def test_released_crates_cannot_depend_on_held_crates(self):
        catalog = {"fixture-held": "held/Cargo.toml", "fixture-core": "core/Cargo.toml"}
        self.write("held/Cargo.toml", '[package]\nname="fixture-held"\nversion="0.15.0"\n')
        self.write("core/Cargo.toml", '[package]\nname="fixture-core"\nversion="0.15.0"\n'
                   '[dependencies]\nfixture-held={version="0.15.0",path="../held"}\n')
        with mock.patch.object(release, "CRATE_MANIFESTS", catalog):
            with mock.patch.object(release, "HELD_CRATES", {"fixture-held": "fixture"}):
                with self.assertRaisesRegex(ValueError, "fixture-core: depends on held crate fixture-held"):
                    release.validate_sources(self.root, "0.15.0")
            with mock.patch.object(release, "HELD_CRATES", {}):
                release.validate_sources(self.root, "0.15.0")

    def test_released_crates_cannot_declare_their_own_workspace_or_patch(self):
        catalog = {"fixture-backend": "backend/Cargo.toml"}
        manifest = self.write(catalog["fixture-backend"],
                              '[package]\nname="fixture-backend"\nversion="0.15.0"\n')
        original = manifest.read_text()
        tables = ("[workspace]\n", '[patch.crates-io]\nfixture-dep={git="https://example.invalid/dep"}\n')
        with mock.patch.object(release, "CRATE_MANIFESTS", catalog):
            for table in tables:
                with self.subTest(table=table):
                    manifest.write_text(original + table)
                    with mock.patch.object(release, "HELD_CRATES", {}):
                        with self.assertRaisesRegex(ValueError, "cannot declare its own"):
                            release.validate_sources(self.root, "0.15.0")
                    # Only a held crate may keep a standalone workspace or source patches.
                    with mock.patch.object(release, "HELD_CRATES", {"fixture-backend": "fixture"}):
                        release.validate_sources(self.root, "0.15.0")

    def test_only_crates_with_their_own_lock_can_be_held(self):
        # A fixture catalog, so both cases survive lifting the live hold.
        catalog = {"fixture-own": "own/Cargo.toml", "fixture-shared": "shared/Cargo.toml"}
        with mock.patch.object(release, "CRATE_MANIFESTS", catalog), mock.patch.object(
            release, "STANDALONE_LOCKS", {"own/Cargo.toml": "own/Cargo.lock"},
        ):
            with mock.patch.object(release, "HELD_CRATES", {"fixture-own": "fixture"}):
                release.require_held_crates_have_own_locks()
            with mock.patch.object(release, "HELD_CRATES", {"fixture-shared": "fixture"}):
                with self.assertRaisesRegex(ValueError, "own lock in STANDALONE_LOCKS: fixture-shared"):
                    release.require_held_crates_have_own_locks()

    def test_vendor_failure_restores_standalone_manifest_bytes(self):
        for relative in release.SOURCE_LOCKS:
            self.write(relative, "version=4\n")
            self.write(str(Path(relative).with_name("Cargo.toml")), "[workspace]\n")
        manifest = self.write("archive/native/jacs-surrealdb/Cargo.toml",
                              '[package]\nname="fixture-backend"\nversion="0.15.0"\n')
        original = manifest.read_bytes()

        def fail_vendor(*args, **kwargs):
            self.assertEqual(tomllib.loads(manifest.read_text())["workspace"], {})
            raise subprocess.CalledProcessError(101, args[0])

        with mock.patch.object(release, "HELD_CRATES", {}), mock.patch.object(
            release, "run", side_effect=fail_vendor,
        ):
            with self.assertRaises(subprocess.CalledProcessError):
                release.vendor_reviewed_dependencies(self.root, self.root)
        self.assertEqual(manifest.read_bytes(), original)
        self.assertFalse((self.root / "vendor-config.toml").exists())

    def nested_checkout(self):
        """Three locked fixture workspaces in the release layout; returns catalog and bytes."""
        catalog = {
            "fixture-core": "core/Cargo.toml",
            "fixture-compat": "archive/native/compat/Cargo.toml",
            "fixture-backend": "archive/native/jacs-surrealdb/Cargo.toml",
        }
        self.write("Cargo.toml", '[workspace]\nmembers=["core"]\nexclude=["archive/native"]\n'
                   'resolver="3"\n[workspace.package]\nlicense="Apache-2.0"\n')
        self.write("archive/native/Cargo.toml", '[workspace]\nmembers=["compat"]\n'
                   'exclude=["jacs-surrealdb"]\nresolver="3"\n[workspace.package]\n'
                   'categories=["cryptography"]\n')
        for name, relative in catalog.items():
            manifest = self.write(relative, f'[package]\nname="{name}"\nversion="0.15.0"\nedition="2024"\n')
            (manifest.parent / "src").mkdir()
            (manifest.parent / "src/lib.rs").write_text("pub fn fixture() {}\n")
            (manifest.parent / "THIRD-PARTY-NOTICES").write_text("Fixture notices\n")
        with (self.root / catalog["fixture-compat"]).open("a") as stream:
            stream.write('categories.workspace=true\n')
            stream.write('[dependencies]\nfixture-core={version="0.15.0",path="../../../core"}\n')
        with (self.root / catalog["fixture-backend"]).open("a") as stream:
            stream.write('[dependencies]\nfixture-compat={version="0.15.0",path="../compat"}\n')
        self.write("THIRD-PARTY-NOTICES", "Portable fixture notices\n")
        for relative in release.SOURCE_LOCKS:
            manifest = str(Path(relative).with_name("Cargo.toml"))
            subprocess.run(["cargo", "generate-lockfile", "--offline", "--manifest-path", manifest],
                           cwd=self.root, env=dict(os.environ, CARGO_NET_OFFLINE="true"),
                           check=True, capture_output=True)
        before = {path.relative_to(self.root).as_posix(): path.read_bytes()
                  for path in self.root.rglob("*") if path.is_file()}
        return catalog, before

    def cargo_metadata(self, source, manifest="Cargo.toml", *, locked=True):
        command = ["cargo", "metadata", "--offline", "--no-deps", "--format-version", "1",
                   "--manifest-path", str(source / manifest)]
        if locked:
            command.append("--locked")
        result = subprocess.run(command, cwd=source, env=dict(os.environ, CARGO_NET_OFFLINE="true"),
                                check=True, text=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        return json.loads(result.stdout)

    def prepare_nested(self, catalog, before, crates, held):
        original_run = release.run

        def staged_run(command, **kwargs):
            # Only Git identity is synthetic; Cargo actually resolves and vendors
            # the reviewed workspaces inside the outer fixture checkout.
            if command[:2] == ["git", "status"]:
                return ""
            if command[:2] == ["git", "ls-files"]:
                return "\0".join(before) + "\0"
            if command[:2] == ["git", "rev-parse"]:
                return "1" * 40 + "\n"
            return original_run(command, **kwargs)

        output = self.root / "target/crate-release"
        with mock.patch.object(release, "CRATE_MANIFESTS", catalog), mock.patch.object(
            release, "CRATES", crates,
        ), mock.patch.object(release, "HELD_CRATES", held), mock.patch.object(
            release, "run", side_effect=staged_run,
        ), mock.patch.dict(os.environ, {"CARGO_NET_OFFLINE": "true"}):
            release.prepare(self.root, output, "0.15.0")
        return output

    @unittest.skipUnless(shutil.which("cargo"), "Cargo is needed for the nested staging regression")
    def test_nested_prepare_preserves_source_workspaces_and_locked_dependencies(self):
        catalog, before = self.nested_checkout()
        source_members = self.cargo_metadata(self.root)["workspace_members"]
        native_members = self.cargo_metadata(self.root, "archive/native/Cargo.toml")["workspace_members"]
        self.assertEqual(len(source_members), 1)
        self.assertEqual(len(native_members), 1)

        output = self.prepare_nested(catalog, before, tuple(catalog), {})

        for relative, contents in before.items():
            self.assertEqual((self.root / relative).read_bytes(), contents, relative)
        self.assertEqual(self.cargo_metadata(self.root)["workspace_members"], source_members)
        self.assertEqual(self.cargo_metadata(self.root, "archive/native/Cargo.toml")["workspace_members"],
                         native_members)
        source = output / "source"
        backend = catalog["fixture-backend"]
        self.assertEqual((source / backend).read_bytes(), before[backend])
        combined = self.cargo_metadata(source)
        self.assertEqual(Path(combined["workspace_root"]).resolve(), source.resolve())
        self.assertEqual({item["name"] for item in combined["packages"]}, set(catalog))
        compat = next(item for item in combined["packages"] if item["name"] == "fixture-compat")
        self.assertEqual(compat["categories"], ["cryptography"])
        self.assertEqual(len(combined["workspace_members"]), len(catalog))
        candidate = json.loads((output / "candidate.json").read_text())
        self.assertEqual(candidate["source_lock_sha256"],
                         {relative: release.sha256(self.root / relative) for relative in release.SOURCE_LOCKS})
        self.assertEqual(candidate["candidate_lock_sha256"], release.sha256(source / "Cargo.lock"))

    @unittest.skipUnless(shutil.which("cargo"), "Cargo is needed for the nested staging regression")
    def test_held_backend_with_unpublished_dependency_stays_outside_the_candidate(self):
        catalog, before = self.nested_checkout()
        backend = catalog["fixture-backend"]
        # Like the real held manifest, the backend roots its own workspace.
        manifest = self.root / backend
        manifest.write_text(manifest.read_text() + "[workspace]\n")
        before[backend] = manifest.read_bytes()
        lock = self.root / Path(backend).with_name("Cargo.lock")
        # A held crate may pin unpublished code; the released crates must still qualify.
        lock.write_text(lock.read_text() + '\n[[package]]\nname = "fixture-backport"\nversion = "1.0.0"\n'
                        'source = "git+https://example.invalid/backport?rev=1#1"\n')
        before[lock.relative_to(self.root).as_posix()] = lock.read_bytes()

        output = self.prepare_nested(catalog, before, ("fixture-core", "fixture-compat"),
                                     {"fixture-backend": "fixture"})

        for relative, contents in before.items():
            self.assertEqual((self.root / relative).read_bytes(), contents, relative)
        source = output / "source"
        self.assertEqual((source / backend).read_bytes(), before[backend])
        workspace = tomllib.loads((source / "Cargo.toml").read_text())["workspace"]
        self.assertNotIn(str(Path(backend).parent), workspace["members"])
        self.assertIn(str(Path(backend).parent), workspace["exclude"])
        combined = self.cargo_metadata(source)
        self.assertEqual({item["name"] for item in combined["packages"]}, {"fixture-core", "fixture-compat"})
        self.assertNotIn("fixture-backport", (source / "Cargo.lock").read_text())
        candidate = json.loads((output / "candidate.json").read_text())
        self.assertEqual(candidate["crates"], ["fixture-core", "fixture-compat"])
        self.assertEqual(set(candidate["source_lock_sha256"]), set(release.WORKSPACE_LOCKS))

    def test_combined_candidates_retain_both_notice_inventories_and_license_texts(self):
        portable = "Portable notice\n  - parser 1.1.3+spec-1.1.0 (https://example.invalid)\nPortable license\n"
        native = "Native notice\n  - parser 1.1.2+spec-1.1.0 (https://example.invalid)\nNative license\n"
        root_notice = self.write("THIRD-PARTY-NOTICES", portable)
        portable_notice = self.write("portable/THIRD-PARTY-NOTICES", portable)
        native_notice = self.write("archive/native/compat/THIRD-PARTY-NOTICES", native)
        catalog = {"portable": "portable/Cargo.toml", "compat": "archive/native/compat/Cargo.toml"}
        with mock.patch.object(release, "CRATE_MANIFESTS", catalog):
            release.supplement_native_notices(self.root)
            combined = native_notice.read_text()
            release.supplement_native_notices(self.root)
        self.assertEqual(native_notice.read_text(), combined)
        self.assertIn(native.strip(), combined)
        self.assertIn(portable, combined)
        self.assertEqual(root_notice.read_text(), portable)
        self.assertEqual(portable_notice.read_text(), portable)

    def test_dirty_candidates_never_invoke_package_or_publish(self):
        self.candidate(publishable=False)
        with mock.patch.object(release.subprocess, "run") as runner:
            with self.assertRaisesRegex(ValueError, "dirty-source"):
                release.publish_one(self.root, "jacs-core")
            runner.assert_not_called()

    def test_complete_candidate_packaging_compiles_extracted_archives_before_evidence(self):
        lock = self.write("source/Cargo.lock", "version = 4\n")
        self.write("candidate.json", json.dumps({
            "version": "0.15.0", "publishable": False, "crates": ["jacs-core"],
            "candidate_lock_sha256": release.sha256(lock),
        }))
        package_dir = self.root / "cargo/package"
        package_dir.mkdir(parents=True)
        shutil.copy2(self.archive(), package_dir / "jacs-core-0.15.0.crate")
        with mock.patch.object(release, "CRATES", ("jacs-core",)), mock.patch.object(release.subprocess, "run") as runner:
            release.package_all(self.root)
        self.assertEqual(runner.call_args.args[0], ["cargo", "package", "--workspace", "--locked"])
        checksums = json.loads((self.root / "checksums.json").read_text())
        self.assertEqual(checksums, {"jacs-core-0.15.0.crate": release.sha256(self.root / "archives/jacs-core-0.15.0.crate")})

    def test_candidate_lock_and_archive_changes_prevent_publication(self):
        archive, _ = self.candidate()
        with mock.patch.object(release.subprocess, "run") as runner:
            archive.write_text("different candidate")
            with self.assertRaisesRegex(ValueError, "candidate checksum changed"):
                release.publish_one(self.root, "jacs-core")
            self.write("source/Cargo.lock", "version=3\n")
            with self.assertRaisesRegex(ValueError, "dependency lock changed"):
                release.publish_one(self.root, "jacs-core")
            runner.assert_not_called()

    def test_verified_repack_must_match_before_registry_upload(self):
        _, repacked = self.candidate()
        repacked.write_text("different repack")
        with mock.patch.object(release.subprocess, "run") as runner, mock.patch.object(
            release, "fetch_exact_version_checksum",
        ) as probe:
            with self.assertRaisesRegex(ValueError, "differs from the complete reviewed candidate"):
                release.publish_one(self.root, "jacs-core")
            self.assertEqual(runner.call_count, 1)
            self.assertEqual(runner.call_args.args[0][1], "package")
            probe.assert_not_called()

    def test_retry_skips_existing_upload_and_verifies_registry_checksum(self):
        archive, _ = self.candidate()
        for exists in (None, "registry checksum"):
            with self.subTest(exists=exists), mock.patch.object(release.subprocess, "run", return_value=mock.Mock(returncode=0)) as runner, mock.patch.object(
                release, "fetch_exact_version_checksum", return_value=exists,
            ), mock.patch.object(release, "wait_for_version") as wait, mock.patch.object(
                release, "verify_archive_checksum",
            ) as verify:
                release.publish_one(self.root, "jacs-core")
                commands = [call.args[0] for call in runner.call_args_list]
                self.assertEqual([command[1] for command in commands], ["package"] if exists else ["package", "publish"])
                self.assertTrue(all("--locked" in command for command in commands))
                wait.assert_called_once_with("jacs-core", "0.15.0")
                verify.assert_called_once_with("jacs-core", "0.15.0", archive)

    def test_archives_require_legal_payload_and_safe_paths(self):
        self.assertEqual(release.validate_archive(self.archive(), "jacs-core", "0.15.0"), {"version": 4})
        for filename in ("LICENSE-APACHE", "THIRD-PARTY-NOTICES"):
            with self.subTest(filename=filename), self.assertRaisesRegex(ValueError, "archive missing"):
                release.validate_archive(self.archive(missing=(filename,)), "jacs-core", "0.15.0")
        with self.assertRaisesRegex(ValueError, "unsupported archive path"):
            release.validate_archive(self.archive(unexpected="jacs-core-0.15.0/../escape"), "jacs-core", "0.15.0")

    def test_archive_notices_must_cover_the_actual_packaged_dependency_version(self):
        lock = 'version=4\n[[package]]\nname="parser"\nversion="1.1.3+spec-1.1.0"\nsource="registry+https://example.invalid"\n'
        notices = "  - parser 1.1.2+spec-1.1.0 (https://example.invalid)\n"
        with self.assertRaisesRegex(ValueError, "dependency notices omit packaged versions"):
            release.validate_archive(self.archive(overrides={"Cargo.lock": lock, "THIRD-PARTY-NOTICES": notices}), "jacs-core", "0.15.0")
        notices += "  - parser 1.1.3+spec-1.1.0 (https://example.invalid)\n"
        self.assertEqual(release.validate_archive(self.archive(overrides={"Cargo.lock": lock, "THIRD-PARTY-NOTICES": notices}), "jacs-core", "0.15.0"), tomllib.loads(lock))

    def test_packaged_lock_cannot_add_unreviewed_or_changed_candidate_dependencies(self):
        source = "registry+https://github.com/rust-lang/crates.io-index"
        external = {"name": "external", "version": "1.0.0", "source": source, "checksum": "reviewed"}
        core = {"name": "jacs-core", "version": "0.15.0", "source": source, "checksum": "candidate"}
        allowed = release.third_party({"package": [external]})
        checksums = {"jacs-core-0.15.0.crate": "candidate"}
        release.validate_packaged_dependencies({"package": [external, core]}, allowed, checksums, "0.15.0")
        with self.assertRaisesRegex(ValueError, "unreviewed external"):
            release.validate_packaged_dependencies({"package": [{**external, "version": "1.0.1"}]}, allowed, checksums, "0.15.0")
        with self.assertRaisesRegex(ValueError, "candidate checksum"):
            release.validate_packaged_dependencies({"package": [{**core, "checksum": "wrong"}]}, allowed, checksums, "0.15.0")


if __name__ == "__main__":
    unittest.main()
