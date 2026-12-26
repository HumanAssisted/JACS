"""Publication order, reruns and refusals, against a stand-in for npm."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import urllib.error
import urllib.parse
from unittest import mock

from scripts import native_bindings_npm_packages as packages
from scripts import native_bindings_npm_publish as release

from test_native_bindings_npm_packages import LIBRARIES, source_files, write_tarball

ROOT = Path(__file__).resolve().parents[2]
VERSION = "1.2.3"
MAIN = "@hai.ai/jacs"
PLATFORM_PACKAGES = [packages.package_name(platform) for platform in packages.PLATFORMS]
IDENTITY_URL = "https://identity.example/token?api-version=2.0"


class FakeNpm:
    """Answers the four requests of a release and records what was asked and uploaded."""

    def __init__(self):
        self.names = {MAIN, *PLATFORM_PACKAGES}
        self.trusted = {MAIN, *PLATFORM_PACKAGES}
        self.published: dict[str, str] = {}
        self.uploads: list[str] = []
        self.requests: list[str] = []
        self.identities = 0
        self.failures: dict[str, list[int]] = {}
        self.unlisted_polls = self.unserved_polls = 0

    def open(self, request, *, timeout):
        url = request.full_url
        self.requests.append(f"{request.get_method()} {url}")
        if request.get_header("User-agent") != "jacs-npm-release/1":
            raise AssertionError("each request names its program")
        for part, codes in self.failures.items():
            if part in url and codes:
                raise urllib.error.HTTPError(url, codes.pop(0), "failure", {}, io.BytesIO())
        if url.startswith(IDENTITY_URL):
            query = urllib.parse.parse_qs(urllib.parse.urlsplit(url).query, strict_parsing=True)
            if query != {"api-version": ["2.0"], "audience": ["npm:registry.npmjs.org"]} or \
                    request.get_header("Authorization") != "Bearer request-secret":
                raise AssertionError("wrong identity request")
            self.identities += 1
            return self.answer({"value": f"identity-secret-{self.identities}"})
        name = urllib.parse.unquote(url.removeprefix(release.REGISTRY + "/"))
        exchange = "-/npm/v1/oidc/token/exchange/package/"
        if name.startswith(exchange):
            if request.get_header("Authorization") != f"Bearer identity-secret-{self.identities}":
                raise AssertionError("each exchange needs its own identity")
            if name.removeprefix(exchange) in self.trusted:
                return self.answer({"token": "publish-secret"})
        elif name.endswith(".tgz"):
            if self.unserved_polls == 0 or name.endswith("0.0.0.tgz"):
                return self.answer({})
            self.unserved_polls -= 1
        elif name in self.names:
            versions = {"0.0.0": {"dist": {"tarball": f"{release.REGISTRY}/{name}/-/package-0.0.0.tgz"}}}
            if name in self.published:
                if self.unlisted_polls == 0:
                    versions[VERSION] = {"dist": {"integrity": self.published[name],
                                                  "tarball": f"{release.REGISTRY}/{name}/-/package.tgz"}}
                else:
                    self.unlisted_polls -= 1
            return self.answer({"dist-tags": {"latest": "0.0.0"}, "versions": versions})
        raise urllib.error.HTTPError(url, 404, "not found", {}, io.BytesIO())

    @staticmethod
    def answer(value):
        return contextlib.closing(io.BytesIO(json.dumps(value).encode()))

    def upload(self, tarball: Path) -> bool:
        name = json.loads(packages.read_tarball(tarball)["package.json"])["name"]
        self.uploads.append(name)
        if name in self.published:
            raise AssertionError(f"{name} was uploaded twice")
        self.published[name] = release.integrity(tarball)
        return True


class Clock:
    """Time that passes only when the script waits or uploads."""

    def __init__(self):
        self.now = 1000.0

    def monotonic(self) -> float:
        return self.now

    def sleep(self, seconds: float) -> None:
        self.now += seconds


class PublishTests(unittest.TestCase):
    def setUp(self):
        self.clock = Clock()
        patch = mock.patch.object(release, "time", self.clock)
        patch.start()
        self.addCleanup(patch.stop)
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.directory = Path(temporary.name)
        self.npm = FakeNpm()
        self.write_candidate(b"first build")
        environment = {"ACTIONS_ID_TOKEN_REQUEST_URL": IDENTITY_URL,
                       "ACTIONS_ID_TOKEN_REQUEST_TOKEN": "request-secret"}
        patch = mock.patch.dict("os.environ", environment)
        patch.start()
        self.addCleanup(patch.stop)

    def write_candidate(self, build: bytes):
        for platform, data in LIBRARIES.items():
            manifest = {"name": packages.package_name(platform), "version": VERSION}
            write_tarball(self.directory / f"{platform}.tgz", {
                "package.json": json.dumps(manifest).encode(), f"jacs.{platform}.node": data + build})
        write_tarball(self.directory / "main.tgz",
                      source_files({}, optionalDependencies=dict.fromkeys(PLATFORM_PACKAGES, VERSION)))

    def publish(self, *, upload=None) -> str:
        with contextlib.redirect_stdout(io.StringIO()) as log:
            release.publish(self.directory, VERSION, open_url=self.npm.open, upload=upload or self.npm.upload)
        return log.getvalue()

    def refuse(self, message: str, error=ValueError, **options) -> str:
        with self.assertRaisesRegex(error, message) as caught:
            self.publish(**options)
        return str(caught.exception)

    def test_the_main_package_is_published_last(self):
        log = self.publish()
        self.assertEqual(self.npm.uploads, [*PLATFORM_PACKAGES, MAIN])
        self.assertNotIn("secret", log)

    def test_the_main_package_waits_until_npm_serves_every_platform_package(self):
        for state in ("unlisted_polls", "unserved_polls"):
            with self.subTest(state):
                self.npm = FakeNpm()
                setattr(self.npm, state, 3)
                requests_before_main = []

                def upload(tarball):
                    if tarball.name == "main.tgz":
                        requests_before_main.extend(self.npm.requests)
                    return self.npm.upload(tarball)

                self.publish(upload=upload)
                self.assertEqual(getattr(self.npm, state), 0)
                self.assertEqual(sum(request.startswith("HEAD") for request in requests_before_main),
                                 len(PLATFORM_PACKAGES) + (3 if state == "unserved_polls" else 0))

    def test_a_platform_package_that_npm_never_serves_blocks_the_main_package(self):
        self.npm.unserved_polls = 1000
        self.refuse("does not serve .*gh run rerun", release.RegistryError)
        self.assertEqual(self.npm.uploads, PLATFORM_PACKAGES)
        self.assertLessEqual(self.clock.now, 1000 + release.WAIT_LIMIT)

    def test_all_packages_together_wait_no_longer_than_one_limit(self):
        # Every package alone is served in time: 404 most of the time, then 200.
        misses = [404] * int(release.WAIT_LIMIT * 0.8 / 10)

        def upload(tarball):
            self.npm.failures = {f"{name}/-/": list(misses) for name in PLATFORM_PACKAGES}
            return self.npm.upload(tarball)

        message = self.refuse("does not serve .*gh run rerun", release.RegistryError, upload=upload)
        self.assertIn(PLATFORM_PACKAGES[1], message)
        self.assertNotIn(MAIN, self.npm.uploads)
        self.assertLessEqual(self.clock.now, 1000 + release.WAIT_LIMIT)

    def test_no_upload_starts_after_the_limit(self):
        def upload(tarball):
            self.clock.sleep(release.UPLOAD_LIMIT)
            return self.npm.upload(tarball)

        self.refuse("no time is left to publish .*gh run rerun", release.RegistryError, upload=upload)
        self.assertLess(len(self.npm.uploads), len(PLATFORM_PACKAGES))
        self.assertLessEqual(self.clock.now, 1000 + release.WAIT_LIMIT + release.UPLOAD_LIMIT)

    def test_the_limits_leave_the_publish_job_time_to_report(self):
        workflow = (ROOT / ".github/workflows/release-npm.yml").read_text()
        job = workflow.split("\n  publish:\n", 1)[1].split("\n    steps:\n", 1)[0]
        minutes = int(job.split("timeout-minutes: ", 1)[1].split("\n", 1)[0])
        self.assertLessEqual(release.WAIT_LIMIT + release.UPLOAD_LIMIT, (minutes - 5) * 60)

    def test_an_upload_that_hangs_is_a_failed_upload(self):
        with mock.patch.object(release.subprocess, "run", side_effect=release.subprocess.TimeoutExpired("npm", 1)) \
                as run, contextlib.redirect_stdout(io.StringIO()):
            self.assertFalse(release.npm_publish(Path("main.tgz")))
        self.assertEqual(run.call_args.kwargs["timeout"], release.UPLOAD_LIMIT)

    def test_a_refusal_while_waiting_stops_at_once(self):
        for code in (302, 400, 401, 403, 405):
            self.npm = FakeNpm()

            def upload(tarball):
                self.npm.failures = {"jacs-darwin-arm64/-/": [code] * 1000}
                return self.npm.upload(tarball)

            with self.subTest(code=code):
                started = self.clock.now
                self.refuse(f"HTTP {code}.*{MAIN} is not published yet.*gh run rerun",
                            release.PermanentError, upload=upload)
                self.assertEqual(self.clock.now, started)
                self.assertEqual(self.npm.uploads, PLATFORM_PACKAGES)

    def test_nothing_is_published_unless_every_package_is_allowed(self):
        self.npm.trusted -= {PLATFORM_PACKAGES[3], MAIN}
        message = self.refuse("does not let this workflow publish")
        self.assertIn(f"{PLATFORM_PACKAGES[3]}, {MAIN}", message)
        self.assertNotIn(PLATFORM_PACKAGES[0], message)
        self.assertNotIn("secret", message)
        self.assertEqual(self.npm.uploads, [])

    def test_a_refused_exchange_is_a_missing_permission_and_an_outage_is_not(self):
        for code in (400, 401, 403):
            self.npm.failures = {"oidc/token/exchange": [code]}
            self.refuse(f"publish {PLATFORM_PACKAGES[0]}\\.")
        self.npm.failures = {"oidc/token/exchange": [503]}
        self.refuse("HTTP 503", release.RegistryError)
        self.assertEqual(self.npm.uploads, [])

    def test_the_workflow_identity_is_required(self):
        with mock.patch.dict("os.environ", {"ACTIONS_ID_TOKEN_REQUEST_TOKEN": ""}):
            self.refuse("id-token: write")
        self.assertEqual(self.npm.uploads, [])

    def test_a_rerun_publishes_only_what_is_missing(self):
        def fail_at_third(tarball):
            return len(self.npm.uploads) < 2 and self.npm.upload(tarball)

        self.refuse("npm publish failed for .*gh run rerun", release.RegistryError, upload=fail_at_third)
        self.assertEqual(self.npm.uploads, PLATFORM_PACKAGES[:2])
        # npm refuses a publisher that did not publish; the finished packages need none.
        self.npm.trusted -= set(PLATFORM_PACKAGES[:2])
        self.publish()
        self.assertEqual(self.npm.uploads, [*PLATFORM_PACKAGES, MAIN])
        self.publish()
        self.assertEqual(self.npm.uploads, [*PLATFORM_PACKAGES, MAIN])

    def test_other_bytes_under_a_published_version_stop_the_release(self):
        self.npm.upload(self.directory / "linux-x64-musl.tgz")
        self.write_candidate(b"second build")
        self.refuse("jacs-linux-x64-musl@1.2.3 with other bytes")
        self.assertEqual(self.npm.uploads, [packages.package_name("linux-x64-musl")])

    def test_an_unclear_registry_answer_stops_the_release_before_it_starts(self):
        for code in (401, 429, 500):
            self.npm.failures = {"jacs-linux-x64-gnu": [code]}
            self.refuse(f"HTTP {code}", release.RegistryError)
        self.assertEqual(self.npm.uploads, [])

    def test_a_registry_outage_while_waiting_is_retried(self):
        def upload(tarball):
            self.npm.failures = {"jacs-darwin-arm64": [503, 429, 408]}
            return self.npm.upload(tarball)

        self.publish(upload=upload)
        self.assertEqual(self.npm.uploads, [*PLATFORM_PACKAGES, MAIN])

    def test_the_single_package_is_not_published_here(self):
        for tarball in self.directory.glob("*.tgz"):
            tarball.unlink()
        write_tarball(self.directory / "main.tgz", source_files())
        self.refuse("single package")
        self.assertEqual(self.npm.uploads, [])


class CheckNamesTests(unittest.TestCase):
    def test_every_missing_name_is_reported_with_the_way_out(self):
        npm = FakeNpm()
        with contextlib.redirect_stdout(io.StringIO()):
            release.check_names(open_url=npm.open)
        # The request that a release depends on is tried for every package.
        self.assertEqual(sum(request.startswith("HEAD") for request in npm.requests), len(PLATFORM_PACKAGES) + 1)
        npm.names -= set(PLATFORM_PACKAGES[1:3])
        with self.assertRaisesRegex(ValueError, "JACS_NPM_PLATFORM_PACKAGES") as caught:
            release.check_names(open_url=npm.open)
        self.assertIn(f"named {PLATFORM_PACKAGES[1]}, {PLATFORM_PACKAGES[2]}.", str(caught.exception))
        self.assertIn("RELEASING.md", str(caught.exception))

    def test_only_a_clear_answer_counts(self):
        npm = FakeNpm()
        npm.failures = {"jacs-darwin-x64": [500]}
        with self.assertRaisesRegex(release.RegistryError, "HTTP 500"):
            release.check_names(open_url=npm.open)

    def test_a_tarball_request_that_npm_does_not_answer_is_found_before_the_build(self):
        for code in (302, 403, 404, 405):
            npm = FakeNpm()
            npm.failures = {f"{MAIN}/-/": [code]}
            with self.subTest(code=code), self.assertRaisesRegex(
                    release.RegistryError, "does not serve" if code == 404 else f"HTTP {code}"):
                release.check_names(open_url=npm.open)

    def test_a_new_run_stops_before_it_rebuilds_a_published_version(self):
        for name in (PLATFORM_PACKAGES[4], MAIN):
            npm = FakeNpm()
            npm.published[name] = "sha512-first-run"
            with contextlib.redirect_stdout(io.StringIO()):
                release.check_names("1.2.4", npm.open)
            with self.assertRaisesRegex(ValueError, f"version 1.2.3 of {name}, .*--failed"):
                release.check_names(VERSION, npm.open)

    def test_bootstrap_only_package_without_latest_tag_passes_check_names(self):
        npm = FakeNpm()
        base_open = npm.open

        def open_bootstrap(request, *, timeout):
            name = urllib.parse.unquote(request.full_url.removeprefix(release.REGISTRY + "/"))
            if name == packages.package_name("linux-arm64-musl"):
                return FakeNpm.answer({
                    "dist-tags": {"bootstrap": "0.0.0"},
                    "versions": {"0.0.0": {"dist": {"tarball": f"{release.REGISTRY}/{name}/-/package-0.0.0.tgz"}}},
                })
            return base_open(request, timeout=timeout)

        with contextlib.redirect_stdout(io.StringIO()):
            release.check_names(VERSION, open_bootstrap)


if __name__ == "__main__":
    unittest.main()
