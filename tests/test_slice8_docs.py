"""Slice 8 README, case-study draft, benchmark fact parity, and pre-replay honesty tests."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_readme_and_case_study_parity_and_honesty() -> None:
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    case_study_path = ROOT / "docs/case-study-draft.md"
    assert case_study_path.is_file()
    case_study = case_study_path.read_text(encoding="utf-8")

    bench = json.loads(
        (ROOT / "data/claims-pii-v1/benchmark-held-out.v1.json").read_text(encoding="utf-8")
    )
    corpus_manifest = json.loads(
        (ROOT / "data/claims-pii-v1/manifest.json").read_text(encoding="utf-8")
    )
    latest_bundle = json.loads((ROOT / "bundles/latest.json").read_text(encoding="utf-8"))

    assert "Implementation follows through reviewed pull requests." not in readme
    assert "Public demo deployment on field.drbee.me is pending cutover" in readme

    for doc_name, text in (("README.md", readme), ("case-study-draft.md", case_study)):
        assert "Demo · fictional client" in text, doc_name
        assert "Sample data · not a model run" in text, doc_name
        assert "field.example-run.v1" in text, doc_name
        assert "one 12 GB RTX 5070" in text, doc_name
        assert "One 12 GB RTX 5070" not in text, doc_name
        assert str(bench["denominator"]) in text, doc_name
        assert corpus_manifest["manifest_sha256"] in text, doc_name
        assert latest_bundle["manifest_sha256"] in text, doc_name
        assert "99.46%" in text or "99.5%" in text, doc_name
        assert "100.0%" in text, doc_name
