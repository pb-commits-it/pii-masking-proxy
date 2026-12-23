#!/bin/sh
set -eu
export PATH="$PATH:/opt/homebrew/bin:/usr/local/bin:/Library/Frameworks/Python.framework/Versions/3.13/bin"
cd "$(dirname -- "$0")/.."
uv lock --check
uv run --locked ruff check .
uv run --locked ruff format --check .
uv run --locked mypy
python3 scripts/check_workflows.py
uv run --locked pytest
uv run --locked pii-proxy corpus --check >/dev/null
uv run --locked pii-proxy fault-controls --check >/dev/null
uv run --locked pii-proxy eval --split held-out --check >/dev/null
uv run --locked pii-proxy commitments --check >/dev/null
uv run --locked pii-proxy export-walkthrough --check >/dev/null
manifest_path=$(python3 -c 'import json; print(json.load(open("bundles/latest.json"))["manifest_path"])')
uv run --locked field-kit recorded verify "$manifest_path" >/dev/null
uv run --locked pii-proxy verify-bundle "$manifest_path" >/dev/null
if [ ! -d node_modules ]; then
  npm ci --ignore-scripts --no-audit --no-fund
fi
npm run check
./scripts/walkthrough.sh --check >/dev/null
rm -rf dist web/public .build
uv build --no-sources
rm -rf dist
