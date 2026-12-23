"""Walkthrough sandbox (--check), embedded WOFF2 glyph coverage, and ci.yml tests."""

from __future__ import annotations

import base64
import io
import json
import re
import subprocess
import xml.etree.ElementTree as ET
from pathlib import Path

import brotli
from fontTools.ttLib import TTFont, woff2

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


def test_embedded_svg_woff2_fonts_and_glyph_coverage() -> None:
    assert brotli.__name__ == "brotli"
    assert hasattr(woff2, "decompress")
    svg_text = (ROOT / "docs/architecture.svg").read_text(encoding="utf-8")
    b64_blobs = re.findall(r"data:font/woff2;base64,([A-Za-z0-9+/=]+)", svg_text)
    assert len(b64_blobs) == 3

    expected_paths = (
        ROOT / "web/fonts/newsreader-var.woff2",
        ROOT / "web/vendor/field-kit-design/fonts/instrument-sans-var.woff2",
        ROOT / "web/vendor/field-kit-design/fonts/martian-mono-var.woff2",
    )
    union_cmap: set[int] = set()
    for b64_str, font_path in zip(b64_blobs, expected_paths, strict=True):
        raw_woff2 = base64.b64decode(b64_str)
        assert raw_woff2 == font_path.read_bytes()
        with TTFont(io.BytesIO(raw_woff2)) as tt:
            cmap = tt.getBestCmap() or {}
            union_cmap.update(cmap.keys())

    svg_root = ET.fromstring(svg_text)
    svg_ns = "{http://www.w3.org/2000/svg}text"
    visible_chars: set[str] = set()
    for elem in svg_root.iter(svg_ns):
        for ch in "".join(elem.itertext()):
            if not ch.isspace():
                visible_chars.add(ch)
    assert visible_chars
    missing = {ch for ch in visible_chars if ord(ch) not in union_cmap}
    assert not missing, f"SVG characters missing from bundled WOFF2 cmaps: {sorted(missing)}"


def test_ui_verifier_script_and_ci_unconditional_ui_verify() -> None:
    assert (ROOT / "web/tools/verify-ui.mjs").is_file()
    ci = json.loads((ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8"))
    ui_steps = ci["jobs"]["ui-verify"]["steps"]
    assert any("npm run verify:ui" in s.get("run", "") for s in ui_steps)
