#!/bin/sh
set -eu
export PATH="$PATH:$HOME/.local/bin"
cd "$(dirname -- "$0")/.."
root="$(pwd)"
if [ ! -x "$root/.venv/bin/python" ] || [ ! -d "$root/node_modules" ]; then
  ./scripts/setup.sh fullstack
fi
if [ -d "$root/.toolchain/python" ]; then
  export UV_PYTHON_INSTALL_DIR="$root/.toolchain/python"
fi
if [ -z "${UV_PYTHON:-}" ]; then
  if [ -n "${FIELD_PYTHON:-}" ]; then
    case "$(uname -s)-$(uname -m)" in
      Darwin-arm64) tc_py="$root/.toolchain/python/cpython-${FIELD_PYTHON}-macos-aarch64-none/bin/python3" ;;
      Linux-x86_64) tc_py="$root/.toolchain/python/cpython-${FIELD_PYTHON}-linux-x86_64-gnu/bin/python3" ;;
      *) tc_py="" ;;
    esac
    if [ -n "$tc_py" ] && [ -x "$tc_py" ]; then
      export UV_PYTHON="$tc_py"
    else
      export UV_PYTHON="$FIELD_PYTHON"
    fi
  elif [ -x "$root/.venv/bin/python" ]; then
    export UV_PYTHON="$(python3 -c 'import os, sys; print(os.path.realpath(sys.argv[1]))' "$root/.venv/bin/python")"
  fi
fi
uv lock --check
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy
uv run --locked field-kit fault-audit src >/dev/null
uv run --locked field-kit readme-lint README.md >/dev/null
uv run --locked pytest
uv run --locked pii-proxy corpus --check >/dev/null
uv run --locked pii-proxy fault-controls --check >/dev/null
uv run --locked pii-proxy eval --split held-out --check >/dev/null
uv run --locked pii-proxy eval-ood --check >/dev/null
uv run --locked pii-proxy commitments --check >/dev/null
uv run --locked pii-proxy export-walkthrough --check >/dev/null
manifest_path=$(python3 -c 'import json; print(json.load(open("bundles/latest.json"))["manifest_path"])')
uv run --locked field-kit recorded verify "$manifest_path" >/dev/null
uv run --locked pii-proxy verify-bundle "$manifest_path" >/dev/null
if [ ! -d node_modules ]; then
  npm ci --include=dev --ignore-scripts --no-audit --no-fund
fi
npm run check
./scripts/walkthrough.sh --check >/dev/null
rm -rf dist web/public .build
uv build --no-sources
rm -rf dist
