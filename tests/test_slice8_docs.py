"""README, reproducibility digests, case-study draft, and OOD/homonym artifact parity tests."""

from __future__ import annotations

import json
import re
import xml.etree.ElementTree as ET
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_readme_reproducibility_and_case_study_parity_and_honesty() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    repro = (ROOT / "docs/reproducibility.md").read_text(encoding="utf-8")
    case_study = (ROOT / "docs/case-study-draft.md").read_text(encoding="utf-8")
    adr003 = (ROOT / "docs/adr/003-dual-canary-fail-closed-leak-gate.md").read_text(
        encoding="utf-8"
    )
    adr008 = (ROOT / "docs/adr/008-fault-injection-leak-controls.md").read_text(encoding="utf-8")

    bench = json.loads(
        (ROOT / "data/claims-pii-v1/benchmark-held-out.v1.json").read_text(encoding="utf-8")
    )
    ood_eval = json.loads((ROOT / "data/eval/ood-eval-report.v1.json").read_text(encoding="utf-8"))
    corpus_manifest = json.loads(
        (ROOT / "data/claims-pii-v1/manifest.json").read_text(encoding="utf-8")
    )
    latest_bundle = json.loads((ROOT / "bundles/latest.json").read_text(encoding="utf-8"))

    assert "Implementation follows through reviewed pull requests." not in readme
    assert "Public demo deployment on field.drbee.me is pending cutover" in readme
    assert "## Quickstart" in readme
    assert "**Prerequisites:**" in readme
    assert "## Limits" in readme
    assert 'export UV_PYTHON_INSTALL_DIR="$PWD/.toolchain/python"' in readme

    ood = ood_eval["ood"]
    clean = ood_eval["clean_negatives"]
    hom = clean["untuned_homonym_probes"]
    mut = ood["pattern_narrowing_mutations"]
    smug = ood["by_category"]["smuggled_token_literal"]

    ood_recall_pct = f"{ood['target_recall']['point'] * 100:.1f}%"
    ood_recall_ratio = f"{ood['targets_masked']} / {ood['targets_total']}"
    ood_leak_str = f"{ood['leaked_items']} / {ood['items_total']}"
    ood_leak_pct = f"{ood['boundary_leak_rate']['point'] * 100:.1f}%"
    unmasked_gate_ratio = f"{ood['gate_caught_among_unmasked']} / {ood['unmasked_items']}"
    mut_ratio = f"{mut['caught_by_independent_gate']} / {mut['trials']}"
    mut_pct = f"{mut['catch_rate'] * 100:.1f}%"
    smug_ratio = f"{smug['gate_blocked']} / {smug['items']}"

    clean_ratio = f"{clean['false_blocked_items']} / {clean['items_total']}"
    clean_wilson_upper = f"{clean['false_block_rate']['ci95_wilson'][1] * 100:.1f}%"
    inv_trials_fmt = f"{clean['synthetic_invoice_stress']['total_trials']:,}"

    hom_fb_ratio = f"{hom['false_blocked_items']} / {hom['items_total']}"
    hom_fb_pct = f"{hom['false_block_rate']['point'] * 100:.1f}%"
    hom_om_ratio = f"{hom['overmasked_items']} / {hom['items_total']}"
    hom_om_pct = f"{hom['overmask_rate']['point'] * 100:.1f}%"
    hom_trials_fmt = f"{hom['random_digit_trials']['total_trials']:,}"
    hom_9d_ratio = (
        f"{hom['random_digit_trials']['homonym_9digit_false_blocks']} / "
        f"{hom['random_digit_trials']['trials_per_width']:,}"
    )

    for doc_name, text in (("README.md", readme), ("case-study-draft.md", case_study)):
        assert "Demo · fictional client" in text, doc_name
        assert "Sample data · not a model run" in text, doc_name
        assert "field.example-run.v1" in text, doc_name
        assert "one 12 GB RTX 5070" in text, doc_name
        assert "One 12 GB RTX 5070" not in text, doc_name
        assert "in-distribution" in text.lower(), doc_name
        assert "in-sample" in text.lower(), doc_name
        assert str(bench["denominator"]) in text, doc_name
        assert ood_recall_pct in text, doc_name
        assert ood_recall_ratio in text, doc_name
        assert ood_leak_str in text, doc_name
        assert ood_leak_pct in text, doc_name
        assert unmasked_gate_ratio in text, doc_name
        assert mut_ratio in text, doc_name
        assert mut_pct in text, doc_name
        assert smug_ratio in text, doc_name
        assert clean_ratio in text, doc_name
        assert clean_wilson_upper in text, doc_name
        assert inv_trials_fmt in text, doc_name
        assert hom_fb_ratio in text, doc_name
        assert hom_fb_pct in text, doc_name
        assert hom_om_ratio in text, doc_name
        assert hom_om_pct in text, doc_name
        assert hom_trials_fmt in text, doc_name
        assert hom_9d_ratio in text, doc_name

    # ADR 003 and ADR 008 must also bind to the JSON artifact and carry in-sample caveats
    assert clean_ratio in adr003 and clean_wilson_upper in adr003
    assert hom_fb_ratio in adr003 and hom_fb_pct in adr003
    assert mut_ratio in adr003 and mut_pct in adr003
    assert mut_ratio in adr008 and mut_pct in adr008 and ood_leak_str in adr008

    # Forbid uncaveated "zero / 0% false blocks", "< 5 ms", and "unseen/real-world" claims
    uncaveated_zero_re = re.compile(
        r"\b(?:zero|`?0(?:\.0+)?(?:\s*%)?`?)\s+(?:clean[- ]invoice\s+|clean\s+)?false[- ]blocks?\b",
        re.IGNORECASE,
    )
    stale_ood_re = re.compile(
        r"\bunseen\s+(?:ood|format\s+recall)\b|\breal-world\s+(?:fnol|snippets|formats)\b|<\s*5\s*ms\b",
        re.IGNORECASE,
    )
    checked_paths = [
        ROOT / "README.md",
        ROOT / "docs/reproducibility.md",
        ROOT / "docs/case-study-draft.md",
        ROOT / "docs/architecture.md",
        ROOT / "docs/architecture.svg",
        ROOT / "docs/architecture-dark.svg",
        *sorted((ROOT / "docs/adr").glob("*.md")),
        *sorted((ROOT / "web").glob("*.html")),
        *sorted((ROOT / "web/src").rglob("*.ts")),
        *sorted((ROOT / "web/src").rglob("*.tsx")),
    ]
    for path in checked_paths:
        doc_text = path.read_text(encoding="utf-8")
        assert stale_ood_re.search(doc_text) is None, f"stale phrasing in {path}"
        if uncaveated_zero_re.search(doc_text) is not None:
            low = doc_text.lower()
            assert "in-sample" in low and "wilson" in low, f"uncaveated 0% false-block in {path}"

    assert corpus_manifest["manifest_sha256"] in repro
    assert bench["deterministic_core_sha256"] in repro
    assert ood_eval["report_sha256"] in repro
    assert latest_bundle["manifest_sha256"] in repro


def _number_token_in_readme(readme_plain: str, token: str) -> bool:
    if "/" in token:
        left, right = (part.strip() for part in token.split("/", 1))
        pattern = (
            r"(?<![0-9])(?<!\d\.)(?<!\d,)"
            + re.escape(left)
            + r"\s*/\s*"
            + re.escape(right)
            + r"(?![0-9%])(?!\.\d)(?!,\d)"
        )
    elif token.endswith("%"):
        pattern = r"(?<![0-9])(?<!\d\.)(?<!\d,)" + re.escape(token) + r"(?![0-9%])"
    else:
        pattern = r"(?<![0-9])(?<!\d\.)(?<!\d,)" + re.escape(token) + r"(?![0-9%])(?!\.\d)(?!,\d)"
    return re.search(pattern, readme_plain) is not None


def test_architecture_plates_numbers_and_figures_match_readme() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    readme_plain = re.sub(r"[`*]", "", readme)

    bundle_files = sorted(p for p in (ROOT / "bundles").rglob("*") if p.is_file())
    bundle_bytes = sum(p.stat().st_size for p in bundle_files)
    bundle_bytes_str = f"{bundle_bytes:,} B"
    bundle_kib_str = f"{bundle_bytes / 1024:.1f} KiB"

    plate_num_re = re.compile(
        r"\d+(?:,\d{3})*\s*/\s*\d+(?:,\d{3})*|\d+\.\d+\.\d+|\d+(?:,\d{3})*(?:\.\d+)?%?"
    )
    svg_ns = "{http://www.w3.org/2000/svg}"
    plate_lines_by_file: dict[str, list[str]] = {}
    missing: list[tuple[str, str, str]] = []

    for rel_svg in ("docs/architecture.svg", "docs/architecture-dark.svg"):
        svg_root = ET.fromstring((ROOT / rel_svg).read_text(encoding="utf-8"))
        visible_lines = [
            "".join(elem.itertext()).strip()
            for elem in svg_root.iter(f"{svg_ns}text")
            if "".join(elem.itertext()).strip()
        ]
        assert visible_lines, rel_svg
        plate_lines_by_file[rel_svg] = visible_lines

        all_text_nodes = [
            *visible_lines,
            *[
                "".join(elem.itertext()).strip()
                for tag in ("title", "desc")
                for elem in svg_root.iter(f"{svg_ns}{tag}")
                if "".join(elem.itertext()).strip()
            ],
        ]
        for line in all_text_nodes:
            for tok in plate_num_re.findall(line):
                if not _number_token_in_readme(readme_plain, tok):
                    missing.append((rel_svg, tok, line))

    assert not missing, f"Plate numbers missing from README.md: {missing}"
    assert bundle_bytes_str in readme_plain, (
        f"README missing measured bundles/ size {bundle_bytes_str}"
    )
    assert bundle_kib_str in readme_plain, f"README missing measured bundles/ KiB {bundle_kib_str}"
    assert (
        plate_lines_by_file["docs/architecture.svg"]
        == plate_lines_by_file["docs/architecture-dark.svg"]
    )

    for rel_svg, visible_lines in plate_lines_by_file.items():
        joined = "\n".join(visible_lines)
        assert "OOD recall 70.1% (61 / 87) · 14 / 62 snippets leak" in joined, rel_svg
        assert re.search(r"14\s*/\s*62[^.\n]*uncued", joined, re.IGNORECASE) is None, rel_svg
        assert bundle_bytes_str in joined and bundle_kib_str in joined, rel_svg
        assert "320 KiB" not in joined, rel_svg
