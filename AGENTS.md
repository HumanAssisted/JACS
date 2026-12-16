# JACS contributor instructions

JACS is a portable cryptographic primitive. The active Cargo workspace contains exactly jacs-core, jacs-wasm, jacs-mobile, jacs-mcp and jacs-cli. Do not reintroduce archived native integrations into their dependency graph. Preserve licenses and compatibility source in archive/native; its AGENTS.md applies to work there.

Document MCP as the primary integration. Node, Python and Go bindings remain
buildable and publishable through the root Makefile and CI, using their separate
native workspace. Coordinate all 17 Rust crates, Python, Go and both npm packages
at the same source version. The native MCP/CLI packages use jacs-mcp-compat and
jacs-cli-compat to preserve the portable package identities; Rust dependency
aliases retain existing source imports. The compatibility CLI binary is jacs-compat.

New agents default to pq2025 (ML-DSA-87). Never fall back to a classical algorithm after an error. Secure Enclave/Keystore custody of a software PQ key is distinct from native hardware PQ signing. ES256 remains explicit compatibility only.

Keep RSA and TLS providers out of `jacs-core` in both workspace resolutions.
Preserve opt-in RFC 10073 hybrid signing and require both components to verify.
Match the exact algorithm when policy requires hybrid. Both ML-DSA and the
composite satisfy `is_post_quantum()`. Preserve historical verification and
wire formats. For the proposed [0.18.0 adapter work](docs/trd/0001-pq-first-agent-protocols.md),
keep protocol adapters independently removable. They may use shared core
primitives. Core must remain usable without any adapter.

Keep crypto, canonicalization, identity updates and envelope validation in jacs-core with no I/O. Thin platform boundaries manage prompts, cancellation, encrypted persistence, transport and error translation. Use zeroizing secret owners and reject stale lifecycle completions. Never expose plaintext private keys or passwords in logs, command arguments, MCP tool parameters, or persistent stores.

The jacs CLI is the single binary (`cargo install jacs-cli`); MCP starts via `jacs mcp` and is verify-only by default. Initialize tracing at the host boundary and route it to stderr; stdio stdout is protocol-only. Keep CLI/MCP contract tests aligned with the actual focused surface, and preserve canonical compatibility fixtures.

Validate affected behavior with focused tests, then required workspace/browser/mobile gates. Run cargo fmt on files touched. Use make check for release-matrix, workspace-boundary, licensing, notices, action-pin and security-exception checks; run cargo audit (`make audit-jacs`) and `cargo deny` for dependency advisory/license graph audits. Release all crates in scripts/release_catalog.py dependency order, except crates held in its HELD_CRATES (aligned source versions, not published); keep exact candidate verification, registry checksums, audit gates, SBOMs and provenance. Source changes must not be represented as already published releases.

Make changes small and reversible. Do not remove archived source or relicense it. Keep official proprietary HAI API/application code outside this public repository. Actual API endpoints and app integration are a separate task.

## Worktrees and disk space

When creating or reusing a worktree, follow [shared Rust cache setup](docs/rust-cache.md):

1. Check disk headroom with `df -h` for the worktree parent and cache filesystem before checkout and substantial builds/tests. Inspect relevant target sizes when needed; `du` can count APFS shared blocks repeatedly. Reclaim disposable outputs or reduce unnecessary build scope if space is insufficient, then complete required verification.
2. Before the first Rust build, run `make rust-cache-preview` from the repository root and, if installed, `kache doctor` from the affected Cargo directory (including `archive/native` and `tools/jacs-mobile-bindgen`). If the binary or user Cargo wrapper is missing and preview reports no conflicts, run `make rust-cache-setup`, then `make rust-cache-smoke`. Setup is once per user/Cargo home, not per worktree; reuse an existing working setup, including one configured for another project. Resolve wrapper/config conflicts instead of silently starting a large uncached build.
3. Share the cache while keeping both target and intermediate build directories separate for concurrent worktrees. Check `CARGO_TARGET_DIR`, `CARGO_BUILD_TARGET_DIR`, `CARGO_BUILD_BUILD_DIR`, and inherited/repo Cargo settings. Never copy or symlink another worktree's targets or copy its absolute target configuration. Keep cache and worktrees on the same filesystem where possible. Avoid duplicate profiles and parallel full suites that consume unnecessary disk.
4. Setup does not reclaim old targets, and the 10 GiB retention setting is not a hard disk quota (reusing an existing kache setup without `~/.config/kache/config.toml` may retain a higher default cap; inspect `kache stats` and `make disk-usage`). Preview cleanup, stop the relevant builds, and remove only task-owned disposable outputs or targets confirmed unused. Preserve other worktrees, tracked files and source.
5. The smoke check qualifies basic cache behavior, not JACS cryptography, native bindings, mobile/WASM or release builds. Preserve the required checks for the affected surface; do not change features, toolchains or release safeguards to increase cache hits.
6. Keep track of what your task creates: worktrees and branches, targets and temporary builds, containers and their volumes, downloads and scratch folders. When its pull request merges or closes, or the task is dropped, remove all of it after confirming nothing in it is uncommitted, unpushed or still running, and say what you removed and how much space came back. Leave other sessions' worktrees and targets alone unless the owner says otherwise, and trim the shared kache only with its own commands.
