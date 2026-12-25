#!/usr/bin/env bash
# Build one native binding from this checkout and run its own test suite.
#
# usage: scripts/native_binding_suites.sh node|python|go
#
# `scripts/native_bindings.sh` checks that release packages build, install and
# work. This runs the binding's full test suite against a debug build instead.
#
# The suites share one agent in archive/native/jacs/tests/scratch, which is
# git-ignored. Tests that load an agent, sign and verify skip themselves without
# it, so this script creates it first and stops if that fails.
set -euo pipefail

surface="${1:-}"
case "$surface" in
  node | python | go) ;;
  *) echo "usage: $0 node|python|go" >&2; exit 2 ;;
esac

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd -P)"
native="$root/archive/native"
target="${CARGO_TARGET_DIR:-$native/target}"
export CARGO_TARGET_DIR="$target"
# Resolve links: the macOS temporary folder is behind one, and JACS refuses linked folders.
scratch="$(cd "$(mktemp -d)" && pwd -P)"
trap 'rm -rf "$scratch"' EXIT

# Without optimization, key derivation and ML-DSA are slow enough to exceed the time
# limits of single tests. Overflow and debug checks stay on.
export CARGO_PROFILE_DEV_OPT_LEVEL="${CARGO_PROFILE_DEV_OPT_LEVEL:-1}"

# Public test value that the suites already use. It protects no real key.
export JACS_PRIVATE_KEY_PASSWORD='TestP@ss123!#'
export JACS_KEYCHAIN_BACKEND=disabled

cargo build --locked --manifest-path "$native/Cargo.toml" -p jacs-cli-compat
export JACS_CLI_BIN="$target/debug/jacs-compat"

fixture="$native/jacs/tests/scratch"
if [ ! -f "$fixture/jacs.config.json" ]; then
  mkdir -p "$fixture"
  (cd "$fixture" && HOME="$scratch" "$JACS_CLI_BIN" quickstart \
    --name fixture-agent --domain fixture.example.com)
fi
test -f "$fixture/jacs.config.json"

case "$surface" in
  node)
    cd "$native/jacsnpm"
    npm ci --ignore-scripts --no-audit --no-fund
    # Keep the reviewed index.js and index.d.ts; only the addon is rebuilt.
    npx --no-install napi build --platform --no-js --output-dir "$scratch/addon" -- --locked
    cp "$scratch"/addon/*.node .
    npm run build:ts
    HOME="$scratch" npm run test:ci
    HOME="$scratch" npm run test:cross-language
    HOME="$scratch" node --test tests/test_parity.js
    ;;
  python)
    cd "$native/jacspy"
    export UV_PROJECT_ENVIRONMENT="$scratch/venv" VIRTUAL_ENV="$scratch/venv"
    uv sync --frozen --all-extras --no-install-project
    uv pip install maturin==1.5.0 pip pytest==9.1.1 pytest-asyncio==1.4.0 pytest-xdist==3.8.0
    PATH="$scratch/venv/bin:$PATH" maturin develop --locked
    HOME="$scratch" "$scratch/venv/bin/python" -m pytest tests -q -rs -n 4
    ;;
  go)
    cargo build --locked --manifest-path "$native/Cargo.toml" -p jacsgo
    cd "$native/jacsgo"
    mkdir -p build
    if [ "$(uname -s)" = Darwin ]; then
      cp "$target/debug/libjacsgo.dylib" build/
      install_name_tool -id '@loader_path/libjacsgo.dylib' build/libjacsgo.dylib
      codesign --force --sign - build/libjacsgo.dylib
    else
      cp "$target/debug/libjacsgo.so" build/
    fi
    GOCACHE="$(go env GOCACHE)"
    GOMODCACHE="$(go env GOMODCACHE)"
    export GOCACHE GOMODCACHE
    HOME="$scratch" DYLD_LIBRARY_PATH="$PWD/build" LD_LIBRARY_PATH="$PWD/build" go test ./...
    ;;
esac
