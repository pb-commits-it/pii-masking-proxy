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


_PLATE_STOPWORDS = frozenset(
    {
        "the",
        "and",
        "for",
        "with",
        "not",
        "all",
        "per",
        "from",
        "into",
        "see",
        "via",
        "only",
        "under",
        "after",
        "both",
        "each",
        "any",
        "are",
        "was",
        "has",
        "have",
        "can",
        "may",
        "its",
        "our",
        "but",
        "use",
        "using",
        "non",
        "pre",
        "post",
        "sub",
        "new",
        "old",
        "live",
        "raw",
        "full",
        "true",
        "false",
        "that",
        "this",
        "when",
        "without",
        "behind",
        "across",
        "every",
        "single",
        "host",
        "method",
        "mode",
        "light",
        "dark",
        "theme",
        "drawn",
        "project",
        "rev",
        "dwg",
        "dec",
        "crate",
        "wire",
        "pass",
        "based",
        "count",
        "axis",
        "starts",
        "mean",
        "min",
        "max",
        "avg",
        "distinct",
        "subtle",
        "total",
        "in",
        "on",
        "of",
        "to",
        "at",
        "by",
        "as",
        "or",
    }
)


def _split_readme_units(readme: str) -> list[tuple[str, str]]:
    """Split README into individual sentences; markdown table rows inherit their header."""
    plain = re.sub(r"[`*]", "", readme)
    lines = plain.splitlines()
    units: list[tuple[str, str]] = []
    hdr = ""
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if not line:
            hdr = ""
            i += 1
            continue
        if line.startswith("|"):
            if i + 1 < len(lines) and re.match(r"^\|[\s:\-|]+\|$", lines[i + 1].strip()):
                hdr = line
                units.append((line, ""))
                i += 2
                continue
            if re.match(r"^\|[\s:\-|]+\|$", line):
                i += 1
                continue
            units.append((line, hdr))
            i += 1
            continue
        hdr = ""
        for part in re.split(r"(?<![A-Z0-9])\.\s+(?=[A-Z0-9(\[])", line):
            part = part.strip()
            if part:
                units.append((part, ""))
        i += 1
    return units


def _find_number_spans(text: str, token: str) -> list[tuple[int, int]]:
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
    return [(m.start(), m.end()) for m in re.finditer(pattern, text)]


def _word_stem_in_text(kw: str, text: str) -> bool:
    k = kw.lower()
    if len(k) <= 4:
        pat = rf"(?<![A-Za-z0-9]){re.escape(k)}(?:e?s)?(?![A-Za-z0-9])"
        return re.search(pat, text, re.IGNORECASE) is not None
    stem = k.rstrip("s")
    if len(stem) >= 6:
        stem = stem[:5]
    pat = rf"(?<![A-Za-z0-9]){re.escape(stem)}[A-Za-z0-9_-]*"
    return re.search(pat, text, re.IGNORECASE) is not None


def _extract_unit_requirement(
    clause: str, rel_start: int, rel_end: int, tok: str
) -> tuple[str, re.Pattern[str]] | None:
    before = clause[:rel_start]
    after = clause[rel_end:]
    if re.search(r"(?:^|[\s(>:×x-])/$", before) and "/" not in tok:
        return (f"/{tok}", re.compile(rf"/{re.escape(tok)}(?![0-9])"))
    if re.search(r"(?<![A-Za-z])exit\s+$", before, re.IGNORECASE):
        return (f"exit {tok}", re.compile(rf"\bexit\s+{re.escape(tok)}\b", re.IGNORECASE))
    if re.search(r"(?<![A-Za-z])n\s*=\s*$", before, re.IGNORECASE):
        return (f"n={tok}", re.compile(rf"\bn\s*=\s*{re.escape(tok)}\b", re.IGNORECASE))
    m_unit = re.match(
        r"^\s*(KiB|MiB|GiB|ms(?![A-Za-z])|us(?![A-Za-z])|µs(?![A-Za-z])|"
        r"B(?![A-Za-z-])|bytes?(?![A-Za-z-])|s(?![A-Za-z])|/s(?![A-Za-z])|"
        r"-bit(?![A-Za-z])|k(?![A-Za-z])|M(?![A-Za-z]))",
        after,
    )
    if m_unit:
        u = m_unit.group(1)
        if u in ("KiB", "MiB", "GiB"):
            return (u, re.compile(rf"(?:\b|\d){re.escape(u)}\b", re.IGNORECASE))
        if u == "ms":
            return ("ms", re.compile(r"(?:\b|\d)ms\b", re.IGNORECASE))
        if u in ("us", "µs"):
            return ("us", re.compile(r"(?:\b|\d)(?:us|µs)\b", re.IGNORECASE))
        if u in ("B", "byte", "bytes"):
            return ("B/bytes", re.compile(r"(?:(?:\b|\d)B(?![A-Za-z-])|\bbytes?(?![A-Za-z-]))"))
        if u in ("s", "/s"):
            return ("s", re.compile(r"(?:(?:\b|\d)s\b|/s\b|\bsec)", re.IGNORECASE))
        if u == "-bit":
            return ("-bit", re.compile(r"(?:-bit\b|\bbits?\b)", re.IGNORECASE))
        if u == "k":
            return ("k", re.compile(r"(?:\d+k\b|\d+,\d{3}\b)", re.IGNORECASE))
        if u == "M":
            return ("M", re.compile(r"\d+(?:\.\d+)?M\b"))
    return None


def _extract_clause_words(text: str) -> list[str]:
    out: list[str] = []
    for w in re.findall(r"[A-Za-z][A-Za-z0-9_-]{1,}", text):
        lw = w.lower().strip("_-")
        if lw in {"ms", "us", "s", "b", "k", "m", "n", "x", "v", "p"}:
            continue
        if len(lw) >= 2 and lw not in _PLATE_STOPWORDS:
            out.append(lw)
    return out


def _is_non_quantity_identifier(line: str, start: int, end: int, tok: str) -> bool:
    before = line[:start]
    after = line[end:]
    if line.strip() in {"1", "2", "3", "4"}:
        return True
    if before.strip() == "" and re.match(r"^(?:\.\s+|\)\s+|\s*/\s+)", after):
        return True
    if re.search(r"·\s*$", before) and re.match(r"^\)\s+", after):
        return True
    if re.search(r"\bLane\s+$", before) and tok in {"1", "2", "3"}:
        return True
    if (
        re.search(r"(?:^|[^A-Za-z])(?:RE|UTF-|S|Z|x|CRC-|SHA-|SMT|v|p)$", before)
        and tok in {"1", "2", "3", "8", "32", "50", "64", "86", "95", "99", "256"}
        and "." not in tok
    ):
        return True
    if before.endswith("x86_") and tok == "64":
        return True
    if (
        "." not in tok
        and len(tok) <= 2
        and before[-1:] in ("_", "\\")
        and (re.match(r"^[\]/,:\s]", after) or end == len(line))
    ):
        return True
    return bool(re.search(r"\b(?:PII|DWG)-$", before))


def _split_subclause(line: str, start: int, end: int) -> tuple[str, int, int]:
    left = max((line.rfind(sep, 0, start) for sep in ("·", "|", ";")), default=-1)
    right_cands = [idx for sep in ("·", "|", ";") if (idx := line.find(sep, end)) != -1]
    right = min(right_cands) if right_cands else len(line)
    sub = line[left + 1 : right]
    lead_ws = len(sub) - len(sub.lstrip())
    sub = sub.strip()
    return sub, start - (left + 1) - lead_ws, end - (left + 1) - lead_ws


def _number_matches_readme_context(
    units: list[tuple[str, str]], line: str, start: int, end: int, tok: str
) -> bool:
    sub, rs, re_ = _split_subclause(line, start, end)
    unit_req = _extract_unit_requirement(sub, rs, re_, tok)
    right_words = _extract_clause_words(sub[re_:])[:2]
    left_words = _extract_clause_words(sub[:rs])[-2:]
    local_ctx = right_words + left_words
    if not local_ctx and not (tok.isdigit() and int(tok) <= 9):
        local_ctx = _extract_clause_words(line)
    req_ctx = (
        (right_words[:2] if right_words else left_words[-2:])
        if (tok.isdigit() and int(tok) <= 9)
        else local_ctx
    )

    for body, hdr in units:
        for s_idx, e_idx in _find_number_spans(body, tok):
            win = body[max(0, s_idx - 80) : min(len(body), e_idx + 80)]
            scoped = f"{hdr} {win}" if hdr else win
            if unit_req and not unit_req[1].search(scoped):
                continue
            if req_ctx and not any(_word_stem_in_text(k, scoped) for k in req_ctx):
                continue
            return True
    return False


def test_architecture_plates_numbers_and_figures_match_readme() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    readme_plain = re.sub(r"[`*]", "", readme)
    readme_units = _split_readme_units(readme)

    bundle_files = sorted(p for p in (ROOT / "bundles").rglob("*") if p.is_file())
    bundle_bytes = sum(p.stat().st_size for p in bundle_files)
    bundle_bytes_str = f"{bundle_bytes:,} B"
    bundle_kib_str = f"{bundle_bytes / 1024:.1f} KiB"

    plate_num_re = re.compile(
        r"\d+(?:,\d{3})*\s*/\s*\d+(?:,\d{3})*|\d+(?:\.\d+){2,3}|\d+(?:,\d{3})*(?:\.\d+)?%?"
    )
    svg_ns = "{http://www.w3.org/2000/svg}"
    plate_lines_by_file: dict[str, list[str]] = {}
    missing: list[tuple[str, str, str]] = []

    for rel_svg in ("docs/architecture.svg", "docs/architecture-dark.svg"):
        raw_bytes = (ROOT / rel_svg).read_bytes()
        assert len(raw_bytes) < 250_000, f"{rel_svg}: {len(raw_bytes)} bytes exceeds 250 KB limit"
        svg_root = ET.fromstring(raw_bytes.decode("utf-8"))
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
            for m in plate_num_re.finditer(line):
                tok = m.group(0)
                if _is_non_quantity_identifier(line, m.start(), m.end(), tok):
                    continue
                if not _number_matches_readme_context(readme_units, line, m.start(), m.end(), tok):
                    missing.append((rel_svg, tok, line))

    assert not missing, f"Plate numbers missing unit/context match in README.md: {missing}"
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
        assert "0 external network calls" not in joined, rel_svg
        assert "127.0.0.1 only · no outbound calls at runtime" in joined, rel_svg

    # Negative self-checks: stray "0" or unstated numbers must NOT match unrelated README sentences.
    assert not _number_matches_readme_context(readme_units, "0 external network calls", 0, 1, "0")
    assert not _number_matches_readme_context(readme_units, "0 widgets", 0, 1, "0")
    assert not _number_matches_readme_context(readme_units, "987654 ms", 0, 6, "987654")
