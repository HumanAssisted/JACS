"""One npm package per platform: what is split, and what is refused."""
import contextlib
import io
import json
import os
from pathlib import Path
import shutil
import struct
import tarfile
import tempfile
import unittest
from unittest import mock

from scripts import native_bindings_npm_packages as packages

ROOT = Path(__file__).resolve().parents[2]
PACKAGE = ROOT / "archive/native/jacsnpm"
VERSION = "1.2.3"


def macho(cpu: int) -> bytes:
    return b"\xcf\xfa\xed\xfe" + struct.pack("<IIIIIII", cpu, 0, 6, 0, 0, 0, 0)


def elf(machine: int, *needed: str) -> bytes:
    """A 64-bit ELF file with only the parts that name its processor and dependencies."""
    names = b"\0" + b"".join(name.encode() + b"\0" for name in needed)
    dynamic = b"".join(struct.pack("<qQ", 1, names.index(name.encode() + b"\0")) for name in needed)
    dynamic_offset, address = 64 + 2 * 56, 0x10000
    names_offset = dynamic_offset + len(dynamic) + 32
    dynamic += struct.pack("<qQqQ", 5, address + names_offset, 0, 0)
    size = names_offset + len(names)
    header = b"\x7fELF\x02\x01\x01" + bytes(9) + struct.pack(
        "<HHIQQQIHHHHHH", 3, machine, 1, 0, 64, 0, 0, 64, 56, 2, 0, 0, 0)
    segments = struct.pack("<IIQQQQQQ", 1, 5, 0, address, address, size, size, 4096)
    segments += struct.pack("<IIQQQQQQ", 2, 6, dynamic_offset, address + dynamic_offset, 0,
                            len(dynamic), len(dynamic), 8)
    return header + segments + dynamic + names


LIBRARIES = {
    "darwin-arm64": macho(0x0100000C),
    "darwin-x64": macho(0x01000007),
    "linux-arm64-gnu": elf(183, "libgcc_s.so.1", "libc.so.6"),
    "linux-arm64-musl": elf(183, "libgcc_s.so.1", "libc.musl-aarch64.so.1"),
    "linux-x64-gnu": elf(62, "libgcc_s.so.1", "libc.so.6"),
    "linux-x64-musl": elf(62, "libgcc_s.so.1", "libc.musl-x86_64.so.1"),
}
REQUIRED = {name: data for name, data in LIBRARIES.items() if name not in packages.OPTIONAL}


def write_tarball(path: Path, files: dict[str, bytes]) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w:gz") as archive:
        for name, data in files.items():
            entry = tarfile.TarInfo(f"package/{name}")
            entry.size = len(data)
            archive.addfile(entry, io.BytesIO(data))
    path.with_name(path.name + ".sha256").write_text(f"{packages.digest(path)}  {path.name}\n")
    return path


def source_files(libraries: dict[str, bytes] = LIBRARIES, **changes) -> dict[str, bytes]:
    """The files that `npm pack` takes from the checkout, with stand-in libraries."""
    manifest = json.loads((PACKAGE / "package.json").read_text()) | {
        "version": VERSION, "files": ["LICENSE", "THIRD-PARTY-NOTICES", "index.js", "src/a2a.js", "jacs.*.node"],
        "bin": {"jacs-cli": "bin/jacs-cli.js"}} | changes
    return {"package.json": json.dumps(manifest).encode(), "README.md": b"main readme\n",
            "LICENSE": b"license\n", "THIRD-PARTY-NOTICES": b"notices\n", "index.js": b"loader\n",
            "src/a2a.js": b"module\n", "bin/jacs-cli.js": b"command\n",
            **{f"jacs.{platform}.node": data for platform, data in libraries.items()}}


class LibraryPlatformTests(unittest.TestCase):
    def test_platform_is_read_from_the_file_itself(self):
        for name, data in LIBRARIES.items():
            with self.subTest(platform=name):
                self.assertEqual(packages.library_platform(data), packages.PLATFORMS[name])

    def test_other_musl_toolchains_name_the_same_library_libc_so(self):
        self.assertEqual(packages.library_platform(elf(62, "libc.so")), packages.PLATFORMS["linux-x64-musl"])

    def test_every_doubtful_file_is_refused(self):
        cases = {
            "empty": b"", "text": b"not a library", "Windows": b"MZ" + bytes(200),
            "universal macOS": b"\xca\xfe\xba\xbe" + bytes(200), "other macOS processor": macho(0x01000012),
            "other Linux processor": elf(243, "libc.so.6"), "32-bit Linux": b"\x7fELF\x01\x01" + bytes(200),
            "no C library": elf(62, "libgcc_s.so.1"), "both C libraries": elf(62, "libc.so.6", "libc.so"),
            "no dynamic section": b"\x7fELF\x02\x01" + bytes(200),
            "truncated": LIBRARIES["linux-x64-gnu"][:130], "truncated header": b"\x7fELF\x02\x01",
            "names outside the file": LIBRARIES["linux-x64-gnu"].replace(
                struct.pack("<qQ", 5, 0x10000 + 64 + 2 * 56 + 4 * 16), struct.pack("<qQ", 5, 0x90000)),
        }
        for name, data in cases.items():
            with self.subTest(name), self.assertRaises(ValueError):
                packages.library_platform(data)


class SplitTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.output = self.root / "output"

    def refuse(self, message: str, files: dict[str, bytes], version: str = VERSION, **options):
        tarball = write_tarball(self.root / "input/main.tgz", files)
        with mock.patch.object(packages, "pack") as pack, self.assertRaisesRegex(ValueError, message):
            packages.split(tarball, version, self.output, **options)
        pack.assert_not_called()

    @unittest.skipUnless(shutil.which("npm"), "npm packs the release tarballs")
    def test_split_packs_every_file_once_at_one_version(self):
        files = source_files()
        # The workflow names the output relative to its checkout.
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(self.root)
        with contextlib.redirect_stdout(io.StringIO()):
            packages.split(write_tarball(self.root / "input/main.tgz", files), VERSION, Path("output"))
        candidate = packages.candidate_packages(self.output, VERSION)
        self.assertEqual(list(candidate), [*map(packages.package_name, packages.PLATFORMS), "@hai.ai/jacs"])

        contents = {name: packages.read_tarball(tarball) for name, tarball in candidate.items()}
        manifests = {name: json.loads(entries.pop("package.json")) for name, entries in contents.items()}
        for platform, target in packages.PLATFORMS.items():
            name = f"@hai.ai/jacs-{platform}"
            with self.subTest(platform=platform):
                readme = contents[name].pop("README.md").decode()
                self.assertIn(platform, readme)
                self.assertEqual(contents[name], {
                    "LICENSE": files["LICENSE"], "THIRD-PARTY-NOTICES": files["THIRD-PARTY-NOTICES"],
                    f"jacs.{platform}.node": LIBRARIES[platform]})
                manifest = manifests[name]
                self.assertEqual((manifest["name"], manifest["version"]), (name, VERSION))
                self.assertEqual(manifest["main"], f"jacs.{platform}.node")
                self.assertEqual((manifest["os"], manifest["cpu"]), ([target.os], [target.cpu]))
                self.assertEqual(manifest.get("libc"), {"gnu": ["glibc"], "musl": ["musl"]}.get(
                    platform.rsplit("-", 1)[-1]))
                self.assertEqual(manifest["repository"]["url"], "https://github.com/HumanAssisted/JACS")
                self.assertNotIn("scripts", manifest)
                self.assertIs(manifest["preferUnplugged"], True)
        main = manifests["@hai.ai/jacs"]
        self.assertEqual(main["optionalDependencies"],
                         {f"@hai.ai/jacs-{platform}": VERSION for platform in packages.PLATFORMS})
        self.assertNotIn("jacs.*.node", main["files"])
        self.assertEqual(contents["@hai.ai/jacs"], {
            name: data for name, data in files.items() if name != "package.json" and not name.endswith(".node")})
        executable = {}
        for name, tarball in candidate.items():
            with tarfile.open(tarball) as archive:
                executable[name] = [entry.name for entry in archive if entry.mode & 0o777 == 0o755]
        self.assertEqual(executable, {
            **{f"@hai.ai/jacs-{platform}": [f"package/jacs.{platform}.node"] for platform in packages.PLATFORMS},
            "@hai.ai/jacs": ["package/bin/jacs-cli.js"]})

    @unittest.skipUnless(shutil.which("npm"), "npm packs the release tarballs")
    def test_an_optional_platform_without_a_library_is_not_listed(self):
        with contextlib.redirect_stdout(io.StringIO()) as log:
            packages.split(write_tarball(self.root / "input/main.tgz", source_files(REQUIRED)), VERSION, self.output)
        self.assertIn("::warning::no native library for linux-arm64-musl", log.getvalue())
        candidate = packages.candidate_packages(self.output, VERSION)
        self.assertNotIn("@hai.ai/jacs-linux-arm64-musl", candidate)
        main = json.loads(packages.read_tarball(candidate["@hai.ai/jacs"])["package.json"])
        self.assertEqual(main["optionalDependencies"], {f"@hai.ai/jacs-{name}": VERSION for name in REQUIRED})

    def test_a_missing_platform_is_refused(self):
        for platform in REQUIRED:
            libraries = {name: data for name, data in LIBRARIES.items() if name != platform}
            with self.subTest(platform=platform):
                self.refuse(f"missing native library for {platform}", source_files(libraries))

    def test_a_library_of_another_platform_is_refused(self):
        for platform, other in (("darwin-arm64", "darwin-x64"), ("linux-x64-gnu", "linux-arm64-gnu"),
                                ("linux-x64-gnu", "linux-x64-musl"), ("linux-x64-musl", "linux-x64-gnu"),
                                ("linux-arm64-musl", "linux-arm64-gnu"),
                                ("darwin-x64", "linux-x64-gnu")):
            with self.subTest(platform=platform, other=other):
                self.refuse(f"jacs.{platform}.node is built for",
                            source_files(LIBRARIES | {platform: LIBRARIES[other]}))
                self.refuse(f"jacs.{platform}.node is built for",
                            source_files({platform: LIBRARIES[other]}), partial=True)

    def test_another_package_or_version_is_refused(self):
        self.refuse("expected @hai.ai/jacs@1.2.4", source_files(), version="1.2.4")
        self.refuse("expected @hai.ai/jacs@", source_files(name="@hai.ai/other"))

    def test_a_package_that_was_already_split_is_refused(self):
        self.refuse("no optionalDependencies", source_files(optionalDependencies={"@hai.ai/jacs-darwin-x64": VERSION}))
        self.refuse("in files", source_files(files=["index.js"]))

    def test_an_existing_output_is_never_mixed_with_a_new_candidate(self):
        self.output.mkdir()
        (self.output / "older.tgz").write_bytes(b"older candidate")
        self.refuse("not empty", source_files())

    def test_a_library_without_its_own_package_is_never_dropped(self):
        self.refuse("no npm package is defined for jacs.linux-s390x-gnu.node",
                    source_files({**LIBRARIES, "linux-s390x-gnu": elf(22, "libc.so.6")}))

    @unittest.skipUnless(shutil.which("npm"), "npm packs the release tarballs")
    def test_a_partial_split_is_for_one_machine_and_never_a_candidate(self):
        only = {"linux-x64-gnu": LIBRARIES["linux-x64-gnu"]}
        with contextlib.redirect_stdout(io.StringIO()):
            platform, main = packages.split(
                write_tarball(self.root / "input/main.tgz", source_files(only)), VERSION, self.output, partial=True)
        self.assertIn("jacs-linux-x64-gnu", platform.name)
        manifest = json.loads(packages.read_tarball(main)["package.json"])
        self.assertEqual(set(manifest["optionalDependencies"]), set(map(packages.package_name, REQUIRED)))
        with self.assertRaisesRegex(ValueError, "found"):
            packages.candidate_packages(self.output, VERSION)


class CandidateTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name).resolve()

    def write_single(self, libraries: dict[str, bytes] = LIBRARIES) -> Path:
        return write_tarball(self.directory / "main.tgz", source_files(libraries))

    def write_split(self, libraries: dict[str, bytes] = LIBRARIES) -> None:
        self.write_main(libraries)
        for platform, data in libraries.items():
            manifest = {"name": packages.package_name(platform), "version": VERSION}
            write_tarball(self.directory / f"{platform}.tgz",
                          {"package.json": json.dumps(manifest).encode(), f"jacs.{platform}.node": data})

    def write_main(self, listed: dict[str, bytes], version: str = VERSION) -> None:
        write_tarball(self.directory / "main.tgz", source_files({}, optionalDependencies={
            packages.package_name(platform): version for platform in listed}))

    def select(self, platform: str) -> tuple[int, list[str]]:
        with contextlib.redirect_stdout(io.StringIO()) as output, contextlib.redirect_stderr(io.StringIO()):
            status = packages.main(["select", str(self.directory), "--version", VERSION, "--platform", platform])
        return status, [Path(line).name for line in output.getvalue().splitlines()]

    def test_the_single_package_serves_every_platform_it_holds(self):
        self.write_single(REQUIRED)
        self.assertEqual(self.select("linux-x64-musl"), (0, ["main.tgz"]))
        self.assertEqual(self.select("linux-arm64-musl"), (packages.NO_LIBRARY_EXIT, []))
        self.write_single()
        self.assertEqual(self.select("linux-arm64-musl"), (0, ["main.tgz"]))

    def test_a_split_candidate_adds_the_package_of_one_platform(self):
        self.write_split()
        for platform in packages.PLATFORMS:
            self.assertEqual(self.select(platform), (0, ["main.tgz", f"{platform}.tgz"]))
        self.assertEqual(self.select("linux-s390x-gnu"), (packages.NO_LIBRARY_EXIT, []))

    def test_an_optional_platform_is_both_listed_and_present_or_neither(self):
        self.write_split(REQUIRED)
        self.assertEqual(self.select("linux-x64-gnu"), (0, ["main.tgz", "linux-x64-gnu.tgz"]))
        self.assertEqual(self.select("linux-arm64-musl"), (packages.NO_LIBRARY_EXIT, []))
        self.write_main(LIBRARIES)  # Lists a package that does not exist.
        self.assertEqual(self.select("linux-x64-gnu"), (1, []))
        self.write_split()
        self.write_main(REQUIRED)  # Does not list a package that exists.
        self.assertEqual(self.select("linux-x64-gnu"), (1, []))

    def test_an_incomplete_candidate_is_an_error_on_every_platform(self):
        self.write_split()
        (self.directory / "darwin-x64.tgz").unlink()
        self.assertEqual(self.select("linux-x64-gnu"), (1, []))
        self.write_split()
        (self.directory / "main.tgz").unlink()
        self.assertEqual(self.select("linux-x64-gnu"), (1, []))

    def test_a_package_without_libraries_never_counts_as_the_single_package(self):
        self.write_single({})
        self.assertEqual(self.select("linux-x64-gnu"), (1, []))
        self.write_main(LIBRARIES)
        self.assertEqual(self.select("linux-x64-gnu"), (1, []))

    def test_changed_bytes_and_other_versions_are_errors(self):
        tarball = self.write_single()
        with self.assertRaisesRegex(ValueError, "expected version 1.2.4"):
            packages.candidate_packages(self.directory, "1.2.4")
        tarball.write_bytes(tarball.read_bytes() + b"\0")
        with self.assertRaisesRegex(ValueError, "checksum"):
            packages.candidate_packages(self.directory, VERSION)
        tarball.with_name("main.tgz.sha256").unlink()
        with self.assertRaisesRegex(ValueError, "checksum"):
            packages.candidate_packages(self.directory, VERSION)

    def test_two_tarballs_of_one_package_are_an_error(self):
        self.write_single()
        write_tarball(self.directory / "again/main.tgz", source_files())
        with self.assertRaisesRegex(ValueError, "more than one"):
            packages.candidate_packages(self.directory, VERSION)

    def test_platform_packages_of_another_version_are_an_error(self):
        self.write_split()
        self.write_main(LIBRARIES, "^1.2.3")
        with self.assertRaisesRegex(ValueError, "every platform package at 1.2.3"):
            packages.candidate_packages(self.directory, VERSION)


class SourceTests(unittest.TestCase):
    def test_the_checked_in_package_stays_installable_without_the_platform_packages(self):
        manifest = json.loads((PACKAGE / "package.json").read_text())
        self.assertNotIn("optionalDependencies", manifest)
        self.assertIn(packages.LIBRARIES, manifest["files"])

    def test_the_loader_knows_every_released_platform(self):
        loader = (PACKAGE / "index.js").read_text()
        for platform in packages.PLATFORMS:
            with self.subTest(platform=platform):
                self.assertIn(f"require('./{packages.library_name(platform)}')", loader)
                self.assertIn(f"require('{packages.package_name(platform)}')", loader)

    def test_building_the_package_keeps_the_reviewed_loader(self):
        scripts = json.loads((PACKAGE / "package.json").read_text())["scripts"]
        builds = [command for command in scripts.values() if "napi build" in command]
        self.assertEqual(len(builds), 3)
        for command in builds:
            self.assertIn("napi build --platform --no-js ", command)

    def test_the_release_workflow_agrees_on_required_and_optional_platforms(self):
        workflow = (ROOT / ".github/workflows/release-npm.yml").read_text()
        for name, platforms in (("REQUIRED", REQUIRED), ("OPTIONAL", packages.OPTIONAL)):
            listed = workflow.split(f"{name}_BINARIES=(\n", 1)[1].split(")", 1)[0].split()
            self.assertEqual(sorted(listed), sorted(f'"jacs.{platform}.node"' for platform in platforms))


class PublishedManifestTests(unittest.TestCase):
    def test_only_platform_packages_at_the_same_version_are_accepted(self):
        for dependencies in (None, {}, dict.fromkeys(map(packages.package_name, packages.PLATFORMS), VERSION)):
            manifest = {} if dependencies is None else {"optionalDependencies": dependencies}
            self.assertEqual(packages.released_platform_packages(manifest, VERSION), list(dependencies or {}))
        for name, required in {
            "@hai.ai/jacs-linux-x64-gnu": "^1.2.3", "@hai.ai/jacs-darwin-x64": "1.2.4", "@hai.ai/jacs-wasm": VERSION,
            "@hai.ai/jacs-random-addon": VERSION,
            "other": VERSION, "@other/jacs-linux-x64-gnu": VERSION, "@hai.ai/jacs-linux-x64-gnu\n": VERSION,
            "@hai.ai/jacs-linux-x64-gnu@npm:other": VERSION, "--registry": VERSION, "@hai.ai/jacs-../x-y": VERSION,
        }.items():
            with self.subTest(name=name, required=required), self.assertRaisesRegex(ValueError, "depends on"):
                packages.released_platform_packages({"optionalDependencies": {name: required}}, VERSION)
        for bad in ([], "not-a-dict", 123):
            with self.subTest(bad=bad), self.assertRaisesRegex(ValueError, "JSON object"):
                packages.released_platform_packages({"optionalDependencies": bad}, VERSION)


if __name__ == "__main__":
    unittest.main()
