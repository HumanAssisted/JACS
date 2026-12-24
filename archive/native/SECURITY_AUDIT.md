# Dependency and release security policy

Security CI audits every primary lockfile, rejects mutable GitHub Action tags,
scans full Git history for secrets, and checks Node, Python, Go, and Rust
dependencies. A known advisory may be ignored only with a named owner, a
bounded exposure statement, and a review date.

The held adapter now uses SurrealDB 4.1.0, which includes the fix for
RUSTSEC-2026-0454. Its component license files specify SurrealDB 4.0 and a
2030-11-03 change date under BUSL-1.1. The database-service restriction and
Apache-2.0 change license apply to those files. The source hashes in
`scripts/third_party_license_clarifications.toml` bind the shipped notices
to the registry packages.

The `chrono` and `humantime` maintenance advisories have dated dispositions
below since 2026-11-26. `chrono` is the only advisory the portable graph may
ignore; `humantime` stays out of it.
[chrono advisory](https://rustsec.org/advisories/RUSTSEC-2026-0543.html) ·
[humantime advisory](https://rustsec.org/advisories/RUSTSEC-2026-0542.html)

## SurrealDB 4.1.0 source update on 2026-12-15

The adapter still uses only the in-memory backend. Both SurrealDB components
that select JWT now require 11.1.0. The source checkout carries the backport
on that version so the WASM dependency graph retains `crypto-bigint 0.7.12`
and `curve25519-dalek 5.1.0`. The lock check rejects a registry JWT with the
same version. The existing RSA review deadline and publication hold remain.
The new `surrealdb-cbor` component has the same license bytes as the other
reviewed components.

## Temporary advisory dispositions

| Advisory | Surface and reachability | Disposition | Owner | Review by |
|---|---|---|---|---|
| RUSTSEC-2023-0071 | The separate SurrealDB lock includes `rsa 0.9.10` through `jsonwebtoken` for WASM; native targets use AWS-LC. The in-memory JACS adapter does not invoke JWT authentication or RSA private-key operations. The vendored JWT test lock exercises RSA against public upstream fixtures only. | Ignore only in the SurrealDB lock and its exact `vendor/jsonwebtoken/Cargo.lock` audit. `jsonwebtoken` 12.0.0 accepts the fixed `rsa 0.10`, but SurrealDB 4.1.0 through 4.1.5 require `jsonwebtoken ^11.1.0`, and 11.1.0 requires `rsa ^0.9.6`. Remove when SurrealDB accepts a `jsonwebtoken` release on `rsa` 0.10, or drops `rsa`. | JACS storage maintainers | 2027-01-23 |
| RUSTSEC-2023-0089 (unmaintained) | `atomic-polyfill` is in the separate SurrealDB geometry/indexing graph through `heapless` for embedded targets; it is absent from the native Linux build and has no reported vulnerability. | Track upstream SurrealDB/geometry migration to `portable-atomic`; cargo-audit continues to report the warning. The stale cargo-deny ignore was removed on 2026-11-05 because its selected graph does not encounter the advisory. | JACS storage maintainers | 2027-01-23 |
| RUSTSEC-2025-0141 (unmaintained) | `bincode 2.0.1` is required by SurrealDB's `surrealmx 1.4.0` persistence code. The JACS adapter opens only an in-memory database without a persistence path. The advisory reports maintenance status, not an exploitable flaw. | Track SurrealDB's serialization dependency; do not add new direct bincode use. | JACS storage maintainers | 2027-01-23 |
| RUSTSEC-2026-0542 (unmaintained) | `humantime` is reached through `surrealdb-rpc` in the SurrealDB adapter lock and through the retained `object_store` 0.13.2 backport's test lock. `object_store` 0.14.3 dropped it on 2026-12-24, so it is absent from the native SDK, observability and portable locks. No patched version or exploitable flaw is reported. | Ignore in `archive/native/deny.toml` only, for the adapter `cargo deny` run; `cargo audit` still warns on the backport's test lock. Its exact parents in those two locks and its absence from the other three are machine-checked. Remove when SurrealDB moves off it. | JACS storage maintainers | 2027-01-23 |
| RUSTSEC-2026-0543 (unmaintained) | `chrono`'s maintainer soft-deprecated it ([chrono#1768](https://github.com/chronotope/chrono/issues/1768)) and filed this advisory; no patched version will be published. As reviewed on 2026-12-24, its only portable parent is `jacs-core` (public signing-deadline and key-use evidence APIs): `rmcp` 3.12 removed its direct dependency and its use of `schemars`' `chrono04` feature. SurrealDB, `object_store` and the native crates also use it in the archive graphs. | The only portable-graph ignore, in both `deny.toml` files, bound to the remaining exact portable parent. The mobile bindgen and `wasmtimer` audits share the root `deny.toml`, so `chrono` is also checked absent from their locks. Remove when `jacs-core`'s public API moves to `time`, a breaking change for Rust callers. | JACS maintainers | 2027-01-23 |

A new vulnerability fails CI. An unmaintained crate fails it only in the locks
where `cargo deny` checks advisories, which leaves out the native SDK lock.
Unsoundness notices for transitive crates are `cargo audit` warnings only. The
2026-12-24 review below lists the open notices. Review dates are deadlines, not
automatic renewals.

The 2026-10-27 review checked these dispositions against the upgraded SurrealDB
3.3.4 graph and renewed them for 30 days. The upstream RustSec advisories for
[RSA](https://github.com/RustSec/advisory-db/blob/main/crates/rsa/RUSTSEC-2023-0071.md),
[atomic-polyfill](https://github.com/RustSec/advisory-db/blob/main/crates/atomic-polyfill/RUSTSEC-2023-0089.md),
and [bincode](https://github.com/RustSec/advisory-db/blob/main/crates/bincode/RUSTSEC-2025-0141.md)
still list no patched release. `cargo tree --locked --all-features --target
x86_64-unknown-linux-gnu` for `jacs-surrealdb/Cargo.toml` contains neither `rsa`
nor `atomic-polyfill`; `bincode` remains through `surrealmx`, `surrealdb-kvs-mem`,
`surrealdb-kvs-any`, and `surrealdb-core`. Source inspection confirmed that the
adapter uses `Surreal::new::<Mem>(())`, exposes no JWT authentication operations,
and configures no persistence path. SurrealMX's bincode calls are confined to
its persistence module. The complete lock still contains all three packages,
so the existing archive-only audit waiver and exact-parent checks remain.
Recheck these assumptions if the backend, targets, authentication, or
persistence configuration changes; this review does not claim the RSA flaw is
fixed or waive any new advisory.

### 2026-12-24 review

All five dispositions were due on 2026-12-26. Each was rechecked against the
updated locks and renewed for 30 days, to 2027-01-23. No upstream release removes
any of them yet:

- **`rsa` and `atomic-polyfill`:** `cargo tree --locked --all-features` for
  `jacs-surrealdb/Cargo.toml` contains neither on `x86_64-unknown-linux-gnu` or
  `aarch64-apple-darwin`. SurrealDB 4.1.5, the newest release, still requires
  `jsonwebtoken ^11.1.0`.
- **`bincode`:** it still arrives only through `surrealmx`. The newest
  `surrealmx`, 1.4.0, requires `bincode ^2.0.1`.
- **`humantime`:** `object_store` 0.14.3 dropped it. `surrealdb-rpc` 4.1.5 still
  requires `humantime ^2.4.0`.
- **`chrono`:** `jacs-core` is still its only portable parent.
- The adapter still opens `Surreal::new::<Mem>(())`, with no JWT authentication
  and no persistence path.

Two groups of open notices do not fail CI and have no ignore entry:

- **`heapless` (unsound), adapter lock:** RUSTSEC-2026-0574 to
  RUSTSEC-2026-0582, fixed in 0.9.4. The native build includes `heapless` 0.8.0
  through SurrealDB's `geo` 0.32 and `rstar` 0.12. The adapter runs no geometry
  queries and is held from publication. `geo` 0.34 allows the fixed version, but
  SurrealDB 4.1.5 still requires `geo ^0.32`.
- **`astral-tokio-tar` 0.6.4 (unmaintained), native SDK lock:**
  RUSTSEC-2026-0440. It arrives only through `testcontainers`, a development
  dependency, so no published package contains it.

### 2026-11-26 review

The three dispositions above were due today, and each was renewed for 30 days
after rechecking its assumptions:

- `cargo tree --locked --all-features` for `jacs-surrealdb/Cargo.toml` on
  `x86_64-unknown-linux-gnu` and `aarch64-apple-darwin` still contains neither
  `rsa` nor `atomic-polyfill`.
- `bincode` still arrives only through `surrealmx` → `surrealdb-kvs-mem` →
  `surrealdb-kvs-any`.
- The adapter still opens `Surreal::new::<Mem>(())` with no JWT authentication
  or persistence path.

The RSA row changed its exit condition. A fixed `rsa 0.10` now exists, and
`jsonwebtoken` 12.0.0 uses it, but SurrealDB 4.0.1 still requires
`jsonwebtoken ^10.4.0`.

The same review added the `chrono` and `humantime` maintenance dispositions.
Before this, the release security gate had failed on every `main` run since at
least 2026-11-09. Each run stopped at the first failing audit step, which hid
later steps; one of them would have reported RUSTSEC-2026-0592 in a vendored
test lock. A dated, parent-bound ignore keeps the gate able to report the next
vulnerability. It does not waive any other advisory.

Removing `chrono` from the portable graph needs two changes: an `rmcp` release
without it, and a breaking `jacs-core` API change from `chrono::DateTime<Utc>`
to `time`.

### 2026-11-05 audit follow-up

The all-features cargo-deny audit reported `advisory-not-detected` for the
atomic-polyfill ignore: that advisory is absent from its selected graph.
Removing the stale ignore cleared that diagnostic while retaining the
whole-lock cargo-audit warning, its review deadline and the existing
exact-parent checks. No dependency or platform coverage was removed.

The same audit exposed [RUSTSEC-2026-0441](https://rustsec.org/advisories/RUSTSEC-2026-0441.html),
issued November 5 for unmaintained `pin-utils`. The separate SurrealDB lock
reached `pin-utils 0.1.0` through `wasmtimer 0.4.3` on WASM; the native Darwin
dependency tree did not contain it. This is a maintenance advisory, with no
patched version or reported exploitable flaw. The current
[crates.io version list](https://crates.io/api/v1/crates/wasmtimer) still ends at
0.4.3, and [upstream's manifest](https://github.com/whizsid/wasmtimer-rs/blob/master/Cargo.toml)
still enables pin-utils for its Tokio support. Upgrading pin-utils to 0.1.1
would not resolve an advisory covering every version.

A narrow [source backport](jacs-surrealdb/vendor/README.md) now replaces
wasmtimer's pin-utils projections with `pin-project-lite` and standard `Pin`.
The SurrealDB lock removes pin-utils without upgrading SurrealDB or changing
any other dependency version. All 24 upstream WASM tests and five added
pinning/cancellation regressions pass in Node, including address-stable
`!Unpin` futures, expiry and simultaneous readiness. Current all-feature
SurrealDB cargo-deny advisory/license checks pass; the separate timer test
lock also passes cargo-audit and cargo-deny. CI retains these WASM executions
and audits. No ignore or platform exclusion was added. SurrealDB's existing
release hold below still applies; the backport is not a published fix.

### Source backports and release blockers after the 2026-10-27 updates

The SurrealDB source lock removes the following vulnerable transitive versions
using narrow backports to three vendored dependencies. Their original licenses,
upstream tests and source provenance are retained in `jacs-surrealdb/vendor`.
No new advisory exception has been added.

| Removed dependency | Advisory | Source fix |
|---|---|---|
| `crypto-bigint 0.5.5` | RUSTSEC-2026-0387 | Backport the P-256/P-384 0.14 migration from jsonwebtoken PR #551 to compatible jsonwebtoken 11.1.0, preserving its public signature traits. The adapter lock uses `crypto-bigint 0.7.12` with `ctutils 0.4.8`. The patch fixes constant-time operations on Thumb-1. [Constant-time fixes #1391](https://github.com/RustCrypto/crypto-bigint/pull/1391) and [#1399](https://github.com/RustCrypto/crypto-bigint/pull/1399), [ctutils update #1384](https://github.com/RustCrypto/crypto-bigint/pull/1384). |
| `quick-xml 0.39.4` | RUSTSEC-2026-0194 / RUSTSEC-2026-0195 | Backport the `quick-xml 0.41` dependency migration to compatible object_store 0.13.2 without changing SurrealDB's cloud backend API or feature set. |
| `pin-utils 0.1.0` | RUSTSEC-2026-0441 | Replace wasmtimer 0.4.3's field projections with maintained pin-project-lite and standard Pin; preserve its timer API and execute upstream and added tests in WASM. |

SurrealDB selects the RustCrypto JWT backend on WASM, where it pulls in
`rsa 0.9.10`. Its native JWT backend uses AWS-LC. On the reviewed native
x86_64 and AArch64 targets, JACS and jacs-core also reach `crypto-bigint` through
P-256. The adapter audit covers the complete lock across targets.

All vendored crates retain separate, locked upstream test graphs, which CI
audits continuously. The object_store test lock has no advisory waiver. The
JWT test lock shares only the existing RSA advisory disposition and its
2027-01-23 deadline: upstream RSA regression tests use public synthetic private
keys, never service secrets. Its exact `rsa <- jsonwebtoken` parent is checked;
the waiver cannot apply to object_store or either main workspace. This extends
the reviewed RSA scope to the upstream tests without adding an ignored advisory
ID. It does not claim that RSA's timing flaw is fixed.

These path patches apply only to checkout builds. Cargo strips workspace
patches when crates are published, so a downstream registry consumer would
still resolve the vulnerable upstream versions. Rust release preparation,
packaging and publication explicitly reject these unpublished dependencies.
Compatible published fixes are required before a crates.io release can qualify;
the source backports must not be represented as already published fixes.
Releases since 0.16.0 therefore hold `jacs-surrealdb` (`HELD_CRATES` in
`scripts/release_catalog.py`): its source version stays aligned, but its lock is
outside the release candidate and crates.io keeps 0.15.0 until those fixes exist.

The same review refreshes every Python extra on Python 3.11–3.14, including the
previously unaudited development extra. Python 3.10 is no longer supported:
the patched dnspython dependency requires Python 3.11. Go candidate/release
jobs use the verified Go 1.26.10 toolchain rather than cached older 1.26 patch
releases, and the complete Go source vulnerability scan passes on that version.

The 2026-09-08 dependency recheck retired the `json-repair` disposition after a
compatible update. Node lock and packed-candidate audits, and Rust workspace and
standalone-lock audits, pass after compatible dependency updates. The SurrealDB
dispositions above remain unchanged.

On 2026-09-09 the optional `crewai` adapter and the `crewai` Python extra were
removed. CrewAI (through 1.15.20) pins `chromadb ~=1.1.0`, and the four ChromaDB
advisories (PYSEC-2026-311 / GHSA-f4j7-r4q5-qw2c, GHSA-2wm9-hf6c-p5cr,
GHSA-36p7-vc44-83pf, GHSA-xph7-9rjv-w5fr) have no patched release even at
ChromaDB 1.5.9. Rather than extend the expired 2026-08-09 exception, the
dependency was dropped: no Python resolution (core, any extra, or `all`)
contains ChromaDB, and `pip-audit` now runs unsuppressed for every extra.

## 2026-09-08 Dependabot reconciliation

The authenticated Dependabot API returned 142 open alerts against the default
branch dependency graph. Comparing every reported vulnerable range with the
locks merged through [PR #132](https://github.com/HumanAssisted/JACS/pull/132)
into `v0.11.4` found 138 patched alert instances, one removed direct dependency
(`opentelemetry_sdk` in the observability example, with patched `0.32.1` still
present transitively), and three still affected ChromaDB instances. Thus 139
of the 142 open alerts are already addressed or absent in this development
branch; this is not a claim that GitHub has closed default-branch alerts.

The remaining open alerts are [#280](https://github.com/HumanAssisted/JACS/security/dependabot/280),
[#281](https://github.com/HumanAssisted/JACS/security/dependabot/281), and
[#282](https://github.com/HumanAssisted/JACS/security/dependabot/282).
The three ChromaDB alerts, and the additional `pip-audit` finding PYSEC-2026-311,
are resolved by the 2026-09-09 removal of the `crewai` extra described above.

All 18 open Dependabot pull requests target `main`. The current locks already
meet or exceed the requested versions in Node PRs #124, #126, #129, #130, #131;
Python PRs #110, #112, #114, #116, #117, #119, #122, #127, #128; and Rust PRs
#115, #118, #125. The `uuid` dependency requested by PR #85 is no longer present.
These pull requests were neither merged separately nor used to dismiss alerts.

This follow-up also tightens compatible minimum requirements without changing
locked distribution versions: SurrealDB `3.2.1` excludes the versions covered
by [GHSA-66r2-5gwj-gxm2](https://github.com/advisories/GHSA-66r2-5gwj-gxm2) and
[GHSA-848m-r628-vrxw](https://github.com/advisories/GHSA-848m-r628-vrxw);
published Python extras require LangChain `1.3.9`, Starlette `1.3.1`, and Pillow
`12.3.0`; development/CI-only uv constraints require LangSmith `0.8.18` and
python-multipart `0.0.31`. The supported Python range and optional integrations
are preserved. Those uv constraints do not become published transitive pins.

The last security workflow on the PR head, [run 34257901360](https://github.com/HumanAssisted/JACS/actions/runs/34257901360),
passed Node and Go but failed the expired ChromaDB exception policy and the
CrewAI Python audit. Later steps in those failing jobs were skipped. The merge
was development consolidation only; it did not make those checks green or
authorize a release.

## Secret-history allowlist

The exact secret-history allowlist is in `.gitleaksignore`; broader path or rule
allowlists are prohibited.

The two allowlisted private-key findings are historical deterministic public
test fixtures that originally lived at `examples/keys/agent_{one,two}_private.pem`
(and later encrypted RSA counterparts in `archive/native/jacs/tests/fixtures/keys/`).
Both the plaintext and encrypted RSA key fixtures have been removed from the
current tree; the allowlist applies only to the exact historical Git-history
fingerprints, not current paths or the private-key detector generally.

The 2026-10-27 source backports also retain public upstream JWT test keys and
tokens, object_store's synthetic test credentials and documentation placeholders.
Their bytes were checked against the checksum-verified published archives; the
backport provenance records every source-file digest. The secret scan additionally
matches ECDSA type names and those SHA-256 digests as generic API keys. The 51
reviewed findings at commit `76998c7aac2459b906e47a16d02326bbdcff5b54` are
allowlisted by exact historical fingerprint only. No fixture may be used as a
trusted credential, and no path or detector has been excluded.

The remaining RSA disposition is additionally bound to the exact version and
parent chain in the SurrealDB 4.1.0 lock and RSA 0.9.10 in the vendor test lock.
The policy checker verifies the waived RustCrypto `rsa 0.9.10` package is absent
from all-feature Linux, macOS and Windows SurrealDB trees, pins `archive/native/Cargo.lock`
to `rsa 0.10.0` solely through `crypto-glue` (`webauthn-rs 0.6.2`, where JACS
rejects RSA WebAuthn credentials at runtime and marks the upstream RSA crate
dependency for deprecation), enforces zero `rsa` crates across the portable
workspace and standalone tool locks, and binds the reviewed JACS storage facade
to SHA-256 `06bf7503532266d231bf3f6abccb081b839cb8bbe76cff094a98e5170093d3fa`.
Upstream SurrealDB can perform private-key JWT signing; the reachability claim
applies only to this private, fixed-query, default `Mem(())` JACS facade.
Any source, version, parent or native-target drift requires renewed review.
The crypto-bigint and basic-toml dispositions from the prior integration head
are retired: the upstream source backports remove those affected packages.
