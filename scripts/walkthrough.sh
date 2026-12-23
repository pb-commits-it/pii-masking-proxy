#!/bin/sh
# One-command local loopback sandbox for pii-masking-proxy on 127.0.0.1:8706.
# Creates a disposable temporary state directory and cleans everything on exit.
set -eu
export PATH="$PATH:$HOME/.local/bin"

check_mode=0
if [ "${1:-}" = "--check" ]; then
  check_mode=1
fi

root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
cd "$root"
if [ -d .toolchain/python ]; then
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

if [ ! -x .venv/bin/python ]; then
  uv sync --locked -q
fi
python_bin="$root/.venv/bin/python"

if [ -n "${PORT:-}" ]; then
  port="$PORT"
elif [ "$check_mode" -eq 1 ]; then
  port=$("$python_bin" -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1", 0)); print(s.getsockname()[1]); s.close()')
else
  port=8706
fi

built_dist=0
if [ ! -f dist/overview.html ]; then
  if [ ! -d node_modules ]; then
    npm ci --include=dev --ignore-scripts --no-audit --no-fund >/dev/null
  fi
  npm run --silent build >/dev/null
  built_dist=1
fi

state=$(mktemp -d "${TMPDIR:-/tmp}/pii-masking-proxy-walkthrough.XXXXXX")
server=""

stop_server() {
  if [ -n "$server" ] && kill -0 "$server" 2>/dev/null; then
    kill -TERM "$server" 2>/dev/null || true
    wait "$server" 2>/dev/null || true
  fi
  server=""
  rm -rf "$state"
  if [ "$check_mode" -eq 1 ] && [ "$built_dist" -eq 1 ]; then
    rm -rf dist web/public .build
  fi
}
trap 'stop_server' EXIT
trap 'stop_server; trap - EXIT; exit 130' INT
trap 'stop_server; trap - EXIT; exit 143' TERM

"$python_bin" -m pii_proxy.serve \
  --state-dir "$state" \
  --listen "127.0.0.1:$port" \
  --origin "http://localhost:$port" \
  --standalone-session \
  --web-dir "$root/dist" \
  --bundles-dir "$root/bundles" &
server=$!

if [ "$check_mode" -eq 1 ]; then
  "$python_bin" - "$port" "$state" <<'PY'
import json
import pathlib
import sys
import time
import urllib.request

port = int(sys.argv[1])
state_dir = pathlib.Path(sys.argv[2])
base = f"http://127.0.0.1:{port}"
origin = f"http://localhost:{port}"
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))

for _ in range(250):
    try:
        with opener.open(f"{base}/healthz", timeout=1) as r:
            if r.status == 200:
                break
    except Exception:
        time.sleep(0.1)
else:
    raise SystemExit("walkthrough server failed to become healthy")

with opener.open(f"{base}/claims/pii-masking-proxy/overview.html", timeout=5) as r_html:
    html_body = r_html.read().decode("utf-8")
    assert r_html.status == 200 and "Weatherglass Mutual" in html_body

with opener.open(f"{base}/claims/pii-masking-proxy/api/v1/state", timeout=5) as r_st:
    assert r_st.headers.get("Set-Cookie") is None
    st_doc = json.loads(r_st.read().decode("utf-8"))
    assert st_doc["live_sandbox"] is True

req_b = urllib.request.Request(
    f"{base}/claims/pii-masking-proxy/api/v1/custom/mask-preview",
    data=json.dumps({"text": "Insured Clara H. Lindstrom, SSN 472-00-6104, [SSN_01]."}).encode(),
    headers={"Content-Type": "application/json", "Origin": origin},
    method="POST",
)
with opener.open(req_b, timeout=5) as r_b:
    assert r_b.headers.get("Cache-Control") == "no-store"
    b_doc = json.loads(r_b.read().decode("utf-8"))
    assert b_doc["roundtrip_exact"] is True
    cookie = r_b.headers.get("Set-Cookie", "").split(";", 1)[0]

v1_files_after_b = len(list((state_dir / "v1").glob("*.db"))) if (state_dir / "v1").exists() else 0
assert v1_files_after_b == 0

headers_a = {"Content-Type": "application/json", "Origin": origin}
if cookie:
    headers_a["Cookie"] = cookie
req_a = urllib.request.Request(
    f"{base}/claims/pii-masking-proxy/api/v1/presets/P-04/run",
    data=b"{}",
    headers=headers_a,
    method="POST",
)
with opener.open(req_a, timeout=5) as r_a:
    a_doc = json.loads(r_a.read().decode("utf-8"))
    assert a_doc["roundtrip_exact"] is True

print(json.dumps({
    "walkthrough_check": "PASS",
    "port": port,
    "path_b_sqlite_files": v1_files_after_b,
    "path_a_preset_roundtrip": True,
}))
PY
  exit 0
fi

echo "Local sandbox on http://localhost:$port/claims/pii-masking-proxy/ (127.0.0.1 only). Ctrl-C stops and cleans temp state."
status=0
wait "$server" || status=$?
server=""
exit "$status"
