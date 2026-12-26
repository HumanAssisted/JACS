#!/usr/bin/env python3
"""Split the packed @hai.ai/jacs tarball into one npm package per platform.

`npm pack` puts every native library into one tarball. `split` moves each
library into its own @hai.ai/jacs-<platform> package. The main package keeps the
JavaScript and lists the others as optional dependencies at exactly its own
version, so npm downloads only the library for the machine at hand. A platform
in OPTIONAL has a package only if the release has its library.

`select` checks a release candidate folder, with either layout, and prints the
tarballs that one platform installs. Nothing here publishes.
"""

from __future__ import annotations

import argparse
from collections.abc import Collection
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys
import tarfile
import tempfile
from typing import NamedTuple

MAIN_PACKAGE = "@hai.ai/jacs"
LIBRARIES = "jacs.*.node"
LEGAL_FILES = ("LICENSE", "THIRD-PARTY-NOTICES")
NO_LIBRARY_EXIT = 3


class Platform(NamedTuple):
    os: str
    cpu: str
    libc: str | None = None


# Every platform with an npm package, in npm's own terms. The key names the
# library (jacs.<key>.node), the package (@hai.ai/jacs-<key>) and the fallback in
# archive/native/jacsnpm/index.js.
PLATFORMS = {
    "darwin-arm64": Platform("darwin", "arm64"),
    "darwin-x64": Platform("darwin", "x64"),
    "linux-arm64-gnu": Platform("linux", "arm64", "glibc"),
    "linux-arm64-musl": Platform("linux", "arm64", "musl"),
    "linux-x64-gnu": Platform("linux", "x64", "glibc"),
    "linux-x64-musl": Platform("linux", "x64", "musl"),
}
# Its build may fail without stopping a release (allow_failure in release-npm.yml).
OPTIONAL = frozenset({"linux-arm64-musl"})


class NoLibrary(ValueError):
    """The candidate is complete, but it has no library for this platform."""


def package_name(platform: str) -> str:
    return f"{MAIN_PACKAGE}-{platform}"


def library_name(platform: str) -> str:
    return LIBRARIES.replace("*", platform)


def platform_dependencies(version: str, available: Collection[str]) -> dict[str, str]:
    """What the main package lists: every platform, but an optional one only if available."""
    return {package_name(platform): version for platform in PLATFORMS
            if platform in available or platform not in OPTIONAL}


def released_platform_packages(manifest: dict, version: str) -> list[str]:
    """Return the platform packages of a published main package, none for the single package.

    Every optional dependency must be a known platform package, at exactly the version
    of the main package.
    """
    raw_dependencies = manifest.get("optionalDependencies")
    if raw_dependencies is None:
        return []
    if not isinstance(raw_dependencies, dict):
        raise ValueError(f"{MAIN_PACKAGE}@{version} optionalDependencies must be a JSON object")
    known_packages = {package_name(platform) for platform in PLATFORMS}
    for name, required in raw_dependencies.items():
        if name not in known_packages or required != version:
            raise ValueError(f"{MAIN_PACKAGE}@{version} depends on {name}@{required}")
    return list(raw_dependencies)


def library_platform(data: bytes) -> Platform:
    """Read operating system, processor and C library from the file, not its name."""
    try:
        if data[:4] == b"\xcf\xfa\xed\xfe":  # 64-bit Mach-O
            cpu = struct.unpack_from("<I", data, 4)[0]
            return Platform("darwin", {0x0100000C: "arm64", 0x01000007: "x64"}[cpu])
        if data[:6] == b"\x7fELF\x02\x01":  # 64-bit little-endian ELF
            cpu = struct.unpack_from("<H", data, 18)[0]
            needed = elf_dependencies(data)
            glibc = "libc.so.6" in needed
            musl = any(name == "libc.so" or name.startswith("libc.musl-") for name in needed)
            if glibc == musl:
                raise ValueError(f"cannot tell the C library from {needed}")
            return Platform("linux", {183: "arm64", 62: "x64"}[cpu], "glibc" if glibc else "musl")
    except (KeyError, IndexError, struct.error, UnicodeDecodeError) as error:
        raise ValueError(f"unreadable or unsupported native library: {error!r}") from error
    raise ValueError("not a 64-bit macOS or Linux library")


def elf_dependencies(data: bytes) -> list[str]:
    """Return the DT_NEEDED names, which a stripped library keeps."""
    table, size, count = struct.unpack_from("<Q", data, 32) + struct.unpack_from("<HH", data, 54)
    segments = [struct.unpack_from("<IIQQQQ", data, table + index * size) for index in range(count)]
    entries = []
    for kind, _flags, offset, _address, _physical, length in segments:
        if kind == 2:  # PT_DYNAMIC
            entries = list(struct.iter_unpack("<qQ", data[offset:offset + length]))
    strings = next((value for tag, value in entries if tag == 5), None)  # DT_STRTAB
    if strings is None:
        return []
    start = next((offset + strings - address for kind, _flags, offset, address, _physical, length in segments
                  if kind == 1 and address <= strings < address + length), None)  # PT_LOAD
    if start is None:
        raise ValueError("the names of its dependencies are outside the file")
    return [data[start + value:data.index(b"\0", start + value)].decode("ascii")
            for tag, value in entries if tag == 1]  # DT_NEEDED


def read_tarball(tarball: Path) -> dict[str, bytes]:
    with tarfile.open(tarball, "r:gz") as archive:
        members = [member for member in archive if not member.isdir()]
        if any(not member.isfile() or not member.name.startswith("package/") for member in members):
            raise ValueError(f"{tarball.name}: unexpected entry in an npm tarball")
        return {member.name.removeprefix("package/"): archive.extractfile(member).read()
                for member in members}


def digest(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def pack(package: Path, output: Path) -> Path:
    """Pack one folder with npm and record the SHA-256 the way sha256sum does."""
    result = subprocess.run(["npm", "pack", "--ignore-scripts", "--json", "--pack-destination",
                             str(output.resolve())],
                            cwd=package, check=True, text=True, stdout=subprocess.PIPE)
    packed = json.loads(result.stdout)
    if len(packed) != 1:
        raise ValueError("expected exactly one npm tarball")
    tarball = output / packed[0]["filename"]
    tarball.with_name(tarball.name + ".sha256").write_text(f"{digest(tarball)}  {tarball.name}\n")
    return tarball


def write_package(folder: Path, files: dict[str, bytes], manifest: dict) -> None:
    text = json.dumps(manifest, indent=2, ensure_ascii=False) + "\n"
    for name, data in {**files, "package.json": text.encode()}.items():
        path = folder / name
        if not path.resolve().is_relative_to(folder.resolve()):
            raise ValueError(f"npm tarball entry leaves its package: {name}")
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    # Some hardened systems load a library only if it is executable.
    for name in (*manifest.get("bin", {}).values(), *(name for name in files if name.endswith(".node"))):
        (folder / name).chmod(0o755)


def platform_manifest(main: dict, platform: str) -> dict:
    target = PLATFORMS[platform]
    manifest = {
        "name": package_name(platform),
        "version": main["version"],
        "description": f"Native library of {MAIN_PACKAGE} for {platform}",
        "main": library_name(platform),
        "files": [*LEGAL_FILES, library_name(platform)],
        "os": [target.os],
        "cpu": [target.cpu],
        # Yarn Plug'n'Play must unpack the library; the system cannot load it from an archive.
        "preferUnplugged": True,
    }
    if target.libc:
        manifest["libc"] = [target.libc]
    return manifest | {key: main[key] for key in ("author", "license", "engines", "homepage", "repository")}


def platform_readme(platform: str) -> str:
    return (f"# {package_name(platform)}\n\n"
            f"The native library of [`{MAIN_PACKAGE}`](https://www.npmjs.com/package/{MAIN_PACKAGE})\n"
            f"for `{platform}`. Install `{MAIN_PACKAGE}`; npm then adds the package for your\n"
            "platform. This package has no API of its own.\n")


def split(tarball: Path, version: str, output: Path, *, partial: bool = False) -> list[Path]:
    """Write the platform packages, then the main package; return their tarballs.

    `partial` packs only the libraries that are there, for a test on one machine.
    Such a folder is not a release candidate: `candidate_packages` rejects it.
    """
    files = read_tarball(tarball)
    main = json.loads(files["package.json"])
    if main.get("name") != MAIN_PACKAGE or main.get("version") != version:
        raise ValueError(f"expected {MAIN_PACKAGE}@{version}, found {main.get('name')}@{main.get('version')}")
    if main.get("optionalDependencies") or LIBRARIES not in main["files"]:
        raise ValueError(f"{MAIN_PACKAGE} must list {LIBRARIES} in files and have no optionalDependencies")
    libraries = {}
    for platform in PLATFORMS:
        data = files.get(library_name(platform))
        if data is None:
            if not partial and platform not in OPTIONAL:
                raise ValueError(f"missing native library for {platform}")
            if not partial:
                print(f"::warning::no native library for {platform}; this release has no package for it")
            continue
        actual = library_platform(data)
        if actual != PLATFORMS[platform]:
            raise ValueError(f"{library_name(platform)} is built for {actual}, not {PLATFORMS[platform]}")
        libraries[platform] = data
    if not libraries:
        raise ValueError("the package has no native library for a released platform")
    unknown = [name for name in files if name.endswith(".node") and name not in map(library_name, libraries)]
    if unknown:
        raise ValueError(f"no npm package is defined for {', '.join(sorted(unknown))}")
    output.mkdir(parents=True, exist_ok=True)
    if any(output.iterdir()):
        raise ValueError(f"output folder is not empty: {output}")

    legal = {name: files[name] for name in LEGAL_FILES}
    packages = {
        platform_manifest(main, platform)["name"]: (
            {**legal, "README.md": platform_readme(platform).encode(), library_name(platform): data},
            platform_manifest(main, platform))
        for platform, data in libraries.items()
    }
    main["files"].remove(LIBRARIES)
    main["optionalDependencies"] = platform_dependencies(version, libraries)
    packages[MAIN_PACKAGE] = (
        {name: data for name, data in files.items() if not name.endswith(".node")}, main)

    tarballs = []
    for contents, manifest in packages.values():
        with tempfile.TemporaryDirectory(prefix="jacs-npm-package-") as temporary:
            write_package(Path(temporary), contents, manifest)
            packed = pack(Path(temporary), output)
        # npm decides what enters a tarball, so compare the result with the plan.
        actual = read_tarball(packed)
        if json.loads(actual.pop("package.json")) != manifest or actual != {
                name: data for name, data in contents.items() if name != "package.json"}:
            raise ValueError(f"npm did not pack {manifest['name']} as assembled")
        print(f"{manifest['name']}@{version}: {packed.stat().st_size} bytes")
        tarballs.append(packed)
    return tarballs


def candidate_packages(directory: Path, version: str) -> dict[str, Path]:
    """Return a complete release candidate by package name, the main package last.

    A candidate is either the single package with every library, or the main
    package with every platform package. Anything in between is an error. Only
    the library of an optional platform may be missing, together with its package.
    """
    packages, manifests = {}, {}
    for tarball in sorted(directory.rglob("*.tgz")):
        checksum = tarball.with_name(tarball.name + ".sha256")
        if not checksum.is_file() or checksum.read_text() != f"{digest(tarball)}  {tarball.name}\n":
            raise ValueError(f"{tarball.name}: SHA-256 checksum is missing or does not match")
        with tarfile.open(tarball, "r:gz") as archive:
            manifest = json.load(archive.extractfile("package/package.json"))
            manifest["contents"] = set(archive.getnames())
        name = manifest["name"]
        if manifest["version"] != version:
            raise ValueError(f"{tarball.name}: expected version {version}, found {manifest['version']}")
        if name in packages:
            raise ValueError(f"{name}: more than one tarball")
        packages[name], manifests[name] = tarball, manifest
    if MAIN_PACKAGE not in packages:
        raise ValueError(f"no {MAIN_PACKAGE} tarball in {directory}")
    dependencies = manifests[MAIN_PACKAGE].get("optionalDependencies") or {}
    available = [platform for platform in PLATFORMS if package_name(platform) in packages]
    if dependencies and dependencies != platform_dependencies(version, available):
        raise ValueError(f"{MAIN_PACKAGE} must depend on every platform package at {version} or on none")
    if set(packages) != {MAIN_PACKAGE, *dependencies}:
        raise ValueError(f"expected {sorted({MAIN_PACKAGE, *dependencies})}, found {sorted(packages)}")
    for platform in PLATFORMS:
        owner = package_name(platform) if dependencies else MAIN_PACKAGE
        if platform in OPTIONAL and (not dependencies or owner not in packages):
            continue
        if f"package/{library_name(platform)}" not in manifests[owner]["contents"]:
            raise ValueError(f"{owner} has no {library_name(platform)}")
    packages[MAIN_PACKAGE] = packages.pop(MAIN_PACKAGE)
    return packages


def select(directory: Path, version: str, platform: str) -> list[Path]:
    """Return the tarballs that `npm install` needs on one platform."""
    packages = candidate_packages(directory, version)
    main = packages[MAIN_PACKAGE].resolve()
    if len(packages) > 1:
        if package_name(platform) not in packages:
            raise NoLibrary(f"no package for {platform}")
        return [main, packages[package_name(platform)].resolve()]
    with tarfile.open(main, "r:gz") as archive:
        if f"package/{library_name(platform)}" not in archive.getnames():
            raise NoLibrary(f"no library for {platform}")
    return [main]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    child = commands.add_parser("split", help="write one tarball per platform and the main tarball")
    child.add_argument("tarball", type=Path)
    child.add_argument("--output", type=Path, required=True)
    child.add_argument("--version", required=True)
    child = commands.add_parser("select", help=f"print the tarballs for one platform; exit {NO_LIBRARY_EXIT} "
                                               "if the candidate has no library for it")
    child.add_argument("directory", type=Path)
    child.add_argument("--platform", required=True)
    child.add_argument("--version", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "split":
            split(args.tarball, args.version, args.output)
        else:
            for tarball in select(args.directory, args.version, args.platform):
                print(tarball)
    except NoLibrary as error:
        print(f"{error}", file=sys.stderr)
        return NO_LIBRARY_EXIT
    except (OSError, KeyError, ValueError, tarfile.TarError, subprocess.CalledProcessError) as error:
        print(f"ERROR: npm packages: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
