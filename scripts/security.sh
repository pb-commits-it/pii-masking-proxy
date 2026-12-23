#!/usr/bin/env bash
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT}"

export PATH="${ROOT}/.toolchain/bin:${HOME}/.local/bin:${PATH}"

TMP_DIR="$(mktemp -d)"
cleanup() {
  rm -rf "${TMP_DIR}"
}
trap cleanup EXIT

echo "==> Ensure pinned gitleaks scanner"
python3 "${ROOT}/scripts/install_gitleaks.py"

echo "==> Secret scan (gitleaks git + dir)"
"${ROOT}/.toolchain/bin/gitleaks" git --redact --exit-code 1 --no-banner .
"${ROOT}/.toolchain/bin/gitleaks" dir --redact --exit-code 1 --no-banner .

echo "==> Python dependency audit (pip-audit)"
uv export --frozen --no-emit-project --no-emit-package field-kit -o "${TMP_DIR}/audit-requirements.txt"
uvx --from pip-audit==2.9.0 pip-audit --progress-spinner off --disable-pip -r "${TMP_DIR}/audit-requirements.txt"
uvx --from pip-audit==2.9.0 pip-audit --progress-spinner off --disable-pip -r "${ROOT}/toolchain/font-requirements.txt"

echo "==> Web dependency audit (npm audit --omit=dev --audit-level=high)"
if [ ! -d "${ROOT}/node_modules" ]; then
  npm ci --include=dev --ignore-scripts --no-audit --no-fund
fi
npm audit --omit=dev --audit-level=high

echo "security.sh: ALL CHECKS PASSED"
