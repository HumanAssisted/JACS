#!/usr/bin/env python3
"""Publish @hai.ai/jacs with one npm package per platform, the main package last.

`check-names` needs no login: every platform package must exist on npm before a
release, because npm accepts a trusted publisher only for an existing package.
npm must also answer the request with which `publish` waits for a tarball. With
--version it refuses a version that one of the packages already has.

`publish` runs in the release workflow and uses its OpenID Connect identity:
  1. check the complete candidate and its checksums;
  2. compare every version that npm already has with the candidate's bytes;
  3. ask npm whether this workflow may publish each remaining package;
  4. publish the platform packages and wait until npm serves them;
  5. publish the main package.
Nothing is published unless 1 to 3 pass for all packages. A rerun skips packages
that npm already has with the same bytes, and stops at different bytes. The
script ends before the time limit of its job, so that its last message says what
to do.
"""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import subprocess
import sys
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    from http_policy import open_no_redirect
    from native_bindings_npm_packages import MAIN_PACKAGE, PLATFORMS, candidate_packages, package_name
except ModuleNotFoundError:  # Imported through the scripts namespace in tests.
    from scripts.http_policy import open_no_redirect
    from scripts.native_bindings_npm_packages import MAIN_PACKAGE, PLATFORMS, candidate_packages, package_name

REGISTRY = "https://registry.npmjs.org"
USER_AGENT = "jacs-npm-release/1"
RESPONSE_LIMIT = 32 * 1024 * 1024
# No upload starts after the first limit, and none takes longer than the second.
# Together they must stay below timeout-minutes of the publish job.
WAIT_LIMIT = 40 * 60
UPLOAD_LIMIT = 10 * 60
SETUP = 'See "One package per platform" in RELEASING.md.'
RERUN = "rerun only the failed jobs of this workflow run: gh run rerun <run-id> --failed"
FINISH = ("Rerun only the failed jobs of the workflow run that published it "
          "(gh run rerun <run-id> --failed), or release a new version.")


class RegistryError(RuntimeError):
    """npm gave no answer that a release may rely on."""


class PermanentError(RegistryError):
    """Repeating the request does not help."""


class Refused(PermanentError):
    """npm rejected the request itself."""


def fetch(request: urllib.request.Request, label: str, open_url) -> bytes | None:
    """Return the response body, or None if the resource does not exist."""
    request.add_header("User-Agent", USER_AGENT)
    try:
        with open_url(request, timeout=30) as response:
            body = response.read(RESPONSE_LIMIT + 1)
    except urllib.error.HTTPError as error:
        error.close()
        if error.code == 404:
            return None
        if 300 <= error.code < 400:
            raise PermanentError(f"{label}: HTTP {error.code}, and redirects are not followed") from error
        temporary = error.code >= 500 or error.code in (408, 425, 429)
        raise (RegistryError if temporary else Refused)(f"{label}: HTTP {error.code}") from error
    except OSError as error:  # Includes URLError and timeouts.
        raise RegistryError(f"{label}: {error}") from error
    if len(body) > RESPONSE_LIMIT:
        raise RegistryError(f"{label}: response exceeds the size limit")
    return body


def fetch_json(request: urllib.request.Request, label: str, open_url) -> dict | None:
    body = fetch(request, label, open_url)
    if body is None:
        return None
    try:
        value = json.loads(body)
    except ValueError as error:
        raise RegistryError(f"{label}: response is not JSON") from error
    if not isinstance(value, dict):
        raise RegistryError(f"{label}: response is not a JSON object")
    return value


def package_metadata(name: str, open_url) -> dict | None:
    # Ask for what `npm install` reads: npm caches each representation separately.
    request = urllib.request.Request(f"{REGISTRY}/{urllib.parse.quote(name, safe='@')}", headers={
        "Accept": "application/vnd.npm.install-v1+json; q=1.0, application/json; q=0.8, */*"})
    return fetch_json(request, name, open_url)


def published_dist(name: str, version: str, open_url) -> dict | None:
    release = ((package_metadata(name, open_url) or {}).get("versions") or {}).get(version)
    return None if release is None else release["dist"]


def integrity(tarball: Path) -> str:
    return "sha512-" + base64.b64encode(hashlib.sha512(tarball.read_bytes()).digest()).decode()


def require_same_bytes(name: str, version: str, dist: dict, tarball: Path) -> None:
    if dist.get("integrity") != integrity(tarball):
        raise ValueError(
            f"npm already has {name}@{version} with other bytes, and a published version cannot be replaced. "
            f"{FINISH}")


def check_names(version: str | None = None, open_url=open_no_redirect) -> None:
    metadata = {name: package_metadata(name, open_url)
                for name in (*map(package_name, PLATFORMS), MAIN_PACKAGE)}
    missing = [name for name, found in metadata.items() if found is None]
    if missing:
        raise ValueError(
            f"npm has no package named {', '.join(missing)}. {SETUP} To release the single package instead, "
            "delete the repository variable JACS_NPM_PLATFORM_PACKAGES and rerun all jobs.")
    published = [name for name, found in metadata.items() if version in (found.get("versions") or {})]
    if published:
        raise ValueError(f"npm already has version {version} of {', '.join(published)}, "
                         f"and a new build has other bytes. {FINISH}")
    for name, found in metadata.items():
        versions = found.get("versions") or {}
        dist_tags = found.get("dist-tags") or {}
        probe_version = (
            dist_tags.get("latest")
            or next(iter(dist_tags.values()), None)
            or next(iter(versions), None)
        )
        if not probe_version or probe_version not in versions:
            raise RegistryError(f"npm lists no tarball version for {name}; try again in some minutes")
        if not serves_tarball(name, versions[probe_version]["dist"], open_url):
            raise RegistryError(f"npm does not serve {name}@{probe_version} yet; try again in some minutes")
    print(f"npm has all {len(PLATFORMS)} platform packages of {MAIN_PACKAGE}")


def workflow_identity(open_url) -> str:
    """Ask GitHub for an identity token, a new one per use as the npm client does."""
    url, token = (os.environ.get(f"ACTIONS_ID_TOKEN_REQUEST_{part}") for part in ("URL", "TOKEN"))
    if not url or not token:
        raise ValueError("the publish job needs the permission id-token: write")
    address = urllib.parse.urlsplit(url)
    query = urllib.parse.parse_qsl(address.query, keep_blank_values=True)
    query.append(("audience", "npm:registry.npmjs.org"))
    request = urllib.request.Request(address._replace(query=urllib.parse.urlencode(query)).geturl(), headers={
        "Accept": "application/json", "Authorization": f"Bearer {token}"})
    identity = (fetch_json(request, "GitHub identity token", open_url) or {}).get("value")
    if not identity:
        raise RegistryError("GitHub returned no identity token")
    return identity


def require_publish_permission(names: list[str], open_url) -> None:
    """Let npm exchange the workflow identity for each package and drop the result.

    npm answers only for a trusted publisher that matches this repository,
    workflow and environment. It does not say whether that publisher allows
    `npm publish` or only `npm stage publish`.
    """
    refused = []
    for name in names:
        request = urllib.request.Request(
            f"{REGISTRY}/-/npm/v1/oidc/token/exchange/package/{urllib.parse.quote(name, safe='@')}",
            data=b"", method="POST", headers={
                "Accept": "application/json", "Authorization": f"Bearer {workflow_identity(open_url)}"})
        try:
            exchanged = fetch_json(request, f"publish permission for {name}", open_url)
        except Refused:
            exchanged = None
        if not (exchanged or {}).get("token"):
            refused.append(name)
    if refused:
        raise ValueError(f"npm does not let this workflow publish {', '.join(refused)}. {SETUP} "
                         f"Nothing was published by this attempt. Then {RERUN}")


def serves_tarball(name: str, dist: dict, open_url) -> bool:
    url = dist["tarball"]
    if not url.startswith(f"{REGISTRY}/"):
        raise ValueError(f"{name}: unexpected tarball address {url}")
    return fetch(urllib.request.Request(url, method="HEAD"), f"{name} tarball", open_url) is not None


def is_served(name: str, version: str, tarball: Path, open_url) -> bool:
    """npm can list a version minutes before it serves the tarball."""
    dist = published_dist(name, version, open_url)
    if dist is None:
        return False
    require_same_bytes(name, version, dist, tarball)
    return serves_tarball(name, dist, open_url)


def wait_until_served(name: str, version: str, tarball: Path, open_url, deadline: float, delay: float) -> None:
    while True:
        try:
            if is_served(name, version, tarball, open_url):
                print(f"{name}@{version}: served by npm", flush=True)
                return
        except PermanentError as error:
            raise PermanentError(f"{error}. {MAIN_PACKAGE} is not published yet. "
                                 f"After the cause is fixed, {RERUN}") from error
        except RegistryError as error:
            print(f"waiting for npm: {error}", flush=True)
        if time.monotonic() + delay > deadline:
            raise RegistryError(f"npm does not serve {name}@{version} yet. Later, {RERUN}")
        time.sleep(delay)


def npm_publish(tarball: Path) -> bool:
    try:
        return subprocess.run(["npm", "publish", str(tarball), "--access", "public", "--provenance"],
                              timeout=UPLOAD_LIMIT).returncode == 0
    except subprocess.TimeoutExpired:
        print(f"npm publish took over {UPLOAD_LIMIT} seconds", flush=True)
        return False


def publish(directory: Path, version: str, *, open_url=open_no_redirect, upload=npm_publish,
            time_limit: float = WAIT_LIMIT, delay: float = 10) -> None:
    deadline = time.monotonic() + time_limit
    packages = candidate_packages(directory, version)
    if len(packages) == 1:
        raise ValueError("this candidate is the single package, which has its own publish step")
    pending = []
    for name, tarball in packages.items():
        dist = published_dist(name, version, open_url)
        if dist is None:
            pending.append(name)
        else:
            require_same_bytes(name, version, dist, tarball)
            print(f"{name}@{version}: npm already has these bytes", flush=True)
    require_publish_permission(pending, open_url)

    def upload_package(name: str) -> None:
        if name not in pending:
            return
        if time.monotonic() > deadline:
            raise RegistryError(f"no time is left to publish {name}. Published packages stay valid. "
                                f"To continue, {RERUN}")
        if not upload(packages[name]):
            raise RegistryError(f"npm publish failed for {name}. Published packages stay valid. "
                                f"After the cause is fixed, {RERUN}")

    platforms = [name for name in packages if name != MAIN_PACKAGE]
    for name in platforms:
        upload_package(name)
    # npm install skips an optional package that it cannot get, without an error.
    # The main package must therefore not be available before the others are.
    for name in platforms:
        wait_until_served(name, version, packages[name], open_url, deadline, delay)
    upload_package(MAIN_PACKAGE)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    commands = parser.add_subparsers(dest="command", required=True)
    child = commands.add_parser("check-names", help="require every platform package on npm")
    child.add_argument("--version", help="the version that is about to be built")
    child = commands.add_parser("publish", help="publish one complete release candidate")
    child.add_argument("directory", type=Path)
    child.add_argument("--version", required=True)
    args = parser.parse_args(argv)
    try:
        if args.command == "check-names":
            check_names(args.version)
        else:
            publish(args.directory, args.version)
    except (OSError, KeyError, ValueError, RegistryError) as error:
        print(f"::error::{error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
