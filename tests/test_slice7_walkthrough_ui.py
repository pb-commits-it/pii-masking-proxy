"""Walkthrough sandbox (--check), embedded WOFF2 glyph coverage, and local UI verifier tests."""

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

    expected_paths = (
        ROOT / "web/fonts/newsreader-var.woff2",
        ROOT / "web/vendor/field-kit-design/fonts/instrument-sans-var.woff2",
        ROOT / "web/vendor/field-kit-design/fonts/martian-mono-var.woff2",
    )
    forbidden_plate_re = re.compile(
        r"\b(?:qwen\S*|q4_k_m|rtx\s*\d+|5070|gpu|record(?:ing|er|ed)|weatherglass|wgm)\b",
        re.IGNORECASE,
    )
    for rel_svg in ("docs/architecture.svg", "docs/architecture-dark.svg"):
        svg_text = (ROOT / rel_svg).read_text(encoding="utf-8")
        b64_blobs = re.findall(r"data:font/woff2;base64,([A-Za-z0-9+/=]+)", svg_text)
        assert len(b64_blobs) == 3, rel_svg

        union_cmap: set[int] = set()
        for b64_str, font_path in zip(b64_blobs, expected_paths, strict=True):
            raw_woff2 = base64.b64decode(b64_str)
            assert raw_woff2 == font_path.read_bytes(), (rel_svg, font_path)
            with TTFont(io.BytesIO(raw_woff2)) as tt:
                cmap = tt.getBestCmap() or {}
                union_cmap.update(cmap.keys())

        svg_no_fonts = re.sub(r"data:font/woff2;base64,[A-Za-z0-9+/=]+", "", svg_text)
        hit = forbidden_plate_re.search(svg_no_fonts)
        assert hit is None, f"forbidden content {hit.group(0)!r} in {rel_svg}"

        svg_root = ET.fromstring(svg_text)
        svg_ns = "{http://www.w3.org/2000/svg}text"
        visible_chars: set[str] = set()
        for elem in svg_root.iter(svg_ns):
            for ch in "".join(elem.itertext()):
                if not ch.isspace():
                    visible_chars.add(ch)
        assert visible_chars, rel_svg
        missing = {ch for ch in visible_chars if ord(ch) not in union_cmap}
        assert not missing, f"{rel_svg} chars missing from bundled WOFF2 cmaps: {sorted(missing)}"


def test_ui_verifier_script_and_package_entrypoint() -> None:
    assert (ROOT / "web/tools/verify-ui.mjs").is_file()
    pkg = json.loads((ROOT / "package.json").read_text(encoding="utf-8"))
    assert "verify-ui.mjs" in pkg["scripts"]["verify:ui"]
