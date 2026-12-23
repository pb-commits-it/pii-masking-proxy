"""Command-line interface for pii-masking-proxy."""

from __future__ import annotations

import argparse
import json
from collections.abc import Sequence
from pathlib import Path
from typing import Any

from pii_proxy import __version__
from pii_proxy.corpus import (
    DEFAULT_OOD_REPORT,
    evaluate_corpus_split,
    evaluate_ood_and_negatives,
    generate_corpus,
    run_fault_injection_controls,
    validate_corpus_with_oracle,
)
from pii_proxy.record import (
    build_pre_replay_commitments,
    build_recording_guard,
    export_bundle,
    record_presets_loopback,
    record_scripted_sample_run,
    verify_bundle,
    verify_commitments_file,
)
from pii_proxy.walkthrough_data import build_presets_walkthrough

DEFAULT_CORPUS_MANIFEST = Path("data/claims-pii-v1/manifest.json")
DEFAULT_BENCHMARK_REPORT = Path("data/claims-pii-v1/benchmark-held-out.v1.json")
DEFAULT_COMMITMENTS_PATH = Path("commitments/pre-replay.json")
DEFAULT_WALKTHROUGH_PATH = Path("data/claims-pii-v1/presets-walkthrough.v1.json")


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
    p_corpus.add_argument("--check", action="store_true")
    p_corpus.add_argument("--manifest", type=Path, default=DEFAULT_CORPUS_MANIFEST)
    p_corpus.add_argument("--write-manifest", action="store_true")

    p_fault = sub.add_parser("fault-controls", help="Run 9 rule-drop fault-injection controls")
    p_fault.add_argument("--check", action="store_true")

    p_eval = sub.add_parser("eval", help="Evaluate held-out or development benchmark split")
    p_eval.add_argument("--split", choices=("held-out", "development"), default="held-out")
    p_eval.add_argument("--check", action="store_true")
    p_eval.add_argument("--report", type=Path, default=DEFAULT_BENCHMARK_REPORT)
    p_eval.add_argument("--write-report", action="store_true")

    p_ood = sub.add_parser(
        "eval-ood", help="Evaluate hand-written out-of-distribution & clean-negative suites"
    )
    p_ood.add_argument("--check", action="store_true")
    p_ood.add_argument("--report", type=Path, default=DEFAULT_OOD_REPORT)
    p_ood.add_argument("--write-report", action="store_true")

    p_comm = sub.add_parser("commitments", help="Build or verify commitments/pre-replay.json")
    p_comm.add_argument("--check", action="store_true")
    p_comm.add_argument("--path", type=Path, default=DEFAULT_COMMITMENTS_PATH)
    p_comm.add_argument("--write", action="store_true")

    p_rec = sub.add_parser("record", help="Record 24 masked presets over 127.0.0.1 or sample")
    p_rec.add_argument("--out-dir", type=Path, required=True)
    p_rec.add_argument("--endpoint", help="Loopback URL http://127.0.0.1:8080/v1/chat/completions")
    p_rec.add_argument("--scripted-sample", action="store_true")
    p_rec.add_argument("--commitments", type=Path, default=DEFAULT_COMMITMENTS_PATH)
    p_rec.add_argument("--guard-config", type=Path, default=None)
    p_rec.add_argument("--pause-file", type=Path, default=None)
    p_rec.add_argument("--min-mem-mib", type=int, default=None)

    p_guard = sub.add_parser("guard", help="Inspect optional local host-guard configuration")
    p_guard.add_argument("--check-only", action="store_true")
    p_guard.add_argument("--guard-config", type=Path, default=None)
    p_guard.add_argument("--pause-file", type=Path, default=None)
    p_guard.add_argument("--min-mem-mib", type=int, default=None)

    p_exp = sub.add_parser("export", help="Export allowlisted llm.chat.v1 bundle")
    p_exp.add_argument("--raw-dir", type=Path, required=True)
    p_exp.add_argument("--bundles-dir", type=Path, default=Path("bundles"))
    p_exp.add_argument("--write-latest", action="store_true")

    p_ver = sub.add_parser("verify-bundle", help="Verify bundle digests, zero canaries, and scores")
    p_ver.add_argument("manifest", type=Path)

    p_wt = sub.add_parser("export-walkthrough", help="Build or verify static walkthrough JSON")
    p_wt.add_argument("--check", action="store_true")
    p_wt.add_argument("--path", type=Path, default=DEFAULT_WALKTHROUGH_PATH)
    p_wt.add_argument("--write", action="store_true")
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
        if json.loads(ns.manifest.read_text(encoding="utf-8")) != doc:
            raise SystemExit("Frozen corpus manifest mismatch")
    print(json.dumps(doc, sort_keys=True))
    return 0


def _cmd_eval(ns: argparse.Namespace) -> int:
    corpus = generate_corpus()
    bench = evaluate_corpus_split(corpus, split=ns.split)
    if (
        bench["outbound_leak_count"] != 0
        or bench["input_roundtrip_exact_count"] != bench["denominator"]
    ):
        raise SystemExit("Benchmark pass bar failed")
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
        rep = run_fault_injection_controls()
        if ns.check and rep["catch_rate"] != 1.0:
            raise SystemExit("Fault-injection control check failed")
        print(json.dumps(rep, sort_keys=True))
        return 0
    if ns.command == "eval":
        return _cmd_eval(ns)
    if ns.command == "eval-ood":
        ood_rep = evaluate_ood_and_negatives()
        if ns.write_report:
            _write_canonical_json(ns.report, ood_rep)
        if ns.check:
            if not ns.report.is_file():
                raise SystemExit(f"Missing OOD report: {ns.report}")
            expected = json.loads(ns.report.read_text(encoding="utf-8"))
            if expected.get("report_sha256") != ood_rep["report_sha256"]:
                raise SystemExit("OOD evaluation report SHA-256 mismatch")
        print(json.dumps(ood_rep, sort_keys=True))
        return 0
    if ns.command == "commitments":
        doc = build_pre_replay_commitments()
        if ns.write:
            _write_canonical_json(ns.path, doc)
        if ns.check:
            verify_commitments_file(ns.path)
        print(json.dumps(doc, sort_keys=True))
        return 0
    if ns.command == "guard":
        guard = build_recording_guard(
            guard_config=ns.guard_config,
            pause_file=ns.pause_file,
            min_mem_mib=ns.min_mem_mib,
        )
        reason = guard.check_boundary()
        print(
            json.dumps(
                {
                    "enabled": guard.config.enabled,
                    "status": guard.status_message(),
                    "pause_reason": reason,
                },
                sort_keys=True,
            )
        )
        return 0 if reason is None else 1
    if ns.command == "record":
        if ns.scripted_sample:
            out = record_scripted_sample_run(out_dir=ns.out_dir, commitments_path=ns.commitments)
        elif ns.endpoint:
            out = record_presets_loopback(
                endpoint=ns.endpoint,
                out_dir=ns.out_dir,
                commitments_path=ns.commitments,
                guard_config=ns.guard_config,
                pause_file=ns.pause_file,
                min_mem_mib=ns.min_mem_mib,
            )
        else:
            raise SystemExit("Pass --endpoint http://127.0.0.1:... or --scripted-sample")
        print(json.dumps({"raw_run": str(out)}))
        return 0
    if ns.command == "export":
        info = export_bundle(
            raw_dir=ns.raw_dir, bundles_dir=ns.bundles_dir, write_latest=ns.write_latest
        )
        print(json.dumps(info, sort_keys=True))
        return 0
    if ns.command == "verify-bundle":
        res = verify_bundle(ns.manifest)
        print(json.dumps(res, sort_keys=True))
        return 0
    if ns.command == "export-walkthrough":
        wt_doc = build_presets_walkthrough()
        if ns.write:
            _write_canonical_json(ns.path, wt_doc)
        if ns.check and (
            not ns.path.is_file() or json.loads(ns.path.read_text(encoding="utf-8")) != wt_doc
        ):
            raise SystemExit("Walkthrough JSON mismatch")
        print(json.dumps({"presets": len(wt_doc["presets"]), "status": "OK"}))
        return 0
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
