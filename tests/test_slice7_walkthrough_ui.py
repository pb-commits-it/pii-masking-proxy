"""Slice 7 walkthrough.sh (--check), chrome-lock script, and progressive ci.yml tests."""

from __future__ import annotations

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_walkthrough_check_mode_and_clean_teardown() -> None:
    walkthrough = ROOT / "scripts/walkthrough.sh"
    assert walkthrough.is_file()
    res = subprocess.run(
        [str(walkthrough), "--check"],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    out = json.loads(res.stdout.strip().splitlines()[-1])
    assert out["walkthrough_check"] == "PASS"
    assert out["path_b_sqlite_files"] == 0
    assert out["path_a_preset_roundtrip"] is True


def test_ui_verifier_script_and_ci_unconditional_ui_verify() -> None:
    assert (ROOT / "web/tools/verify-ui.mjs").is_file()
    ci = json.loads((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    ui_steps = ci["jobs"]["ui-verify"]["steps"]
    assert any("npm run verify:ui" in s.get("run", "") for s in ui_steps)
