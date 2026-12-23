"""Command-line interface for pii-masking-proxy."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pii_proxy import __version__
from pii_proxy.corpus import (
    evaluate_corpus_split,
    generate_corpus,
    run_fault_injection_controls,
    validate_corpus_with_oracle,
)

DEFAULT_CORPUS_MANIFEST = Path("data/claims-pii-v1/manifest.json")
DEFAULT_BENCHMARK_REPORT = Path("data/claims-pii-v1/benchmark-held-out.v1.json")


def _write_canonical_json(path: Path, doc: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pii-proxy",
        description="Deterministic RE2 PII masking, benchmark, and bundle verification CLI.",
    )
    parser.add_argument("--version", action="version", version=f"pii-proxy {__version__}")
    sub = parser.add_subparsers(dest="command")

    p_corpus = sub.add_parser("corpus", help="Generate or verify claims-pii-v1 corpus")
    p_corpus.add_argument("--check", action="store_true", help="Verify frozen manifest SHA-256")
    p_corpus.add_argument("--manifest", type=Path, default=DEFAULT_CORPUS_MANIFEST)
    p_corpus.add_argument("--write-manifest", action="store_true")

    p_fault = sub.add_parser("fault-controls", help="Run 9 rule-drop fault-injection controls")
    p_fault.add_argument("--check", action="store_true", help="Assert 100% gate + scorer catch")

    p_eval = sub.add_parser("eval", help="Evaluate held-out or development benchmark split")
    p_eval.add_argument("--split", choices=("held-out", "development"), default="held-out")
    p_eval.add_argument("--check", action="store_true", help="Verify deterministic report core")
    p_eval.add_argument("--report", type=Path, default=DEFAULT_BENCHMARK_REPORT)
    p_eval.add_argument("--write-report", action="store_true")
    return parser


def _cmd_corpus(ns: argparse.Namespace) -> int:
    corpus = generate_corpus()
    oracle_receipt = validate_corpus_with_oracle(corpus)
    doc = {**corpus.manifest, "oracle": oracle_receipt}
    if ns.write_manifest:
        _write_canonical_json(ns.manifest, doc)
    if ns.check:
        if not ns.manifest.is_file():
            raise SystemExit(f"Missing frozen corpus manifest: {ns.manifest}")
        expected = json.loads(ns.manifest.read_text(encoding="utf-8"))
        if expected != doc:
            raise SystemExit("Frozen corpus manifest mismatch")
    print(json.dumps(doc, sort_keys=True))
    return 0


def _cmd_fault_controls(ns: argparse.Namespace) -> int:
    report = run_fault_injection_controls()
    if ns.check and (
        report["catch_rate"] != 1.0
        or report["blocked_by_leak_gate"] != 9
        or report["flagged_by_scorer"] != 9
    ):
        raise SystemExit("Fault-injection control check failed")
    print(json.dumps(report, sort_keys=True))
    return 0


def _cmd_eval(ns: argparse.Namespace) -> int:
    corpus = generate_corpus()
    bench = evaluate_corpus_split(corpus, split=ns.split)
    if (
        bench["outbound_leak_count"] != 0
        or bench["input_roundtrip_exact_count"] != bench["denominator"]
    ):
        raise SystemExit("Benchmark pass bar failed (outbound leaks > 0 or roundtrip < 100%)")
    if ns.write_report:
        _write_canonical_json(ns.report, bench)
    if ns.check and ns.split == "held-out":
        if not ns.report.is_file():
            raise SystemExit(f"Missing frozen benchmark report: {ns.report}")
        expected = json.loads(ns.report.read_text(encoding="utf-8"))
        if expected.get("deterministic_core_sha256") != bench["deterministic_core_sha256"]:
            raise SystemExit("Deterministic benchmark core SHA-256 mismatch")
    print(json.dumps(bench, sort_keys=True))
    return 0


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args_list = list(argv) if argv is not None else None
    if args_list is not None and len(args_list) == 0:
        return 0
    ns = parser.parse_args(args_list)
    if ns.command == "corpus":
        return _cmd_corpus(ns)
    if ns.command == "fault-controls":
        return _cmd_fault_controls(ns)
    if ns.command == "eval":
        return _cmd_eval(ns)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
