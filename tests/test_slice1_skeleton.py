"""Repository skeleton, vendored field-kit pins, local verification, containment, and ADR tests."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

from pii_proxy import __version__
from pii_proxy.cli import main

ROOT = Path(__file__).resolve().parent.parent


def test_cli_version_and_empty_invocation() -> None:
    assert __version__ == "0.1.0"
    assert main([]) == 0


def test_local_verification_scripts_and_binaries_manifest() -> None:
    assert not (ROOT / ".github/workflows").exists()
    verify_sh = (ROOT / "scripts/verify.sh").read_text(encoding="utf-8")
    security_sh = (ROOT / "scripts/security.sh").read_text(encoding="utf-8")
    assert "pytest" in verify_sh and "npm run check" in verify_sh
    assert "gitleaks" in security_sh and "pip-audit" in security_sh
    assert "npm audit --omit=dev --audit-level=high" in security_sh

    binaries = json.loads((ROOT / ".field/binaries.json").read_text(encoding="utf-8"))
    assert binaries["schema"] == "field.binaries.v1"
    assert len(binaries["files"]) == 7
    for entry in binaries["files"]:
        font_path = ROOT / entry["path"]
        assert font_path.is_file()
        raw = font_path.read_bytes()
        assert len(raw) == entry["bytes"]
        assert hashlib.sha256(raw).hexdigest() == entry["sha256"]


def test_vendored_fieldkit_session_pin() -> None:
    meta = json.loads((ROOT / "src/pii_proxy/_vendor/VENDORED.json").read_text(encoding="utf-8"))
    assert meta["commit"] == "a801186ea01253c7c939ae8b43dfba0ba7b5b558"
    for item in meta["files"].values():
        target = ROOT / item["to"]
        assert hashlib.sha256(target.read_bytes()).hexdigest() == item["sha256"]


def test_containment_units_and_adrs() -> None:
    svc = (ROOT / "deploy/systemd/field-pii-masking-proxy.service").read_text(encoding="utf-8")
    assert "PrivateNetwork=yes" in svc
    assert "RestrictAddressFamilies=AF_UNIX" in svc
    assert "LimitCORE=0" in svc

    ngx = (ROOT / "deploy/nginx/pii-masking-proxy.conf").read_text(encoding="utf-8")
    assert "client_max_body_size 2k;" in ngx
    assert "proxy_max_temp_file_size 0;" in ngx
    assert "limit_req zone=field_pii_custom_req" in ngx
    assert "limit_conn field_pii_conn" in ngx
    assert 'add_header Cache-Control "no-store" always;' in ngx

    arch = (ROOT / "docs/architecture.md").read_text(encoding="utf-8")
    assert "(review only)" not in arch
    assert "one 12 GB RTX 5070" in arch
    assert (ROOT / "docs/architecture.svg").is_file()
    assert (ROOT / "docs/architecture-dark.svg").is_file()
    for idx in range(1, 10):
        matches = list((ROOT / "docs/adr").glob(f"00{idx}-*.md"))
        assert len(matches) == 1
