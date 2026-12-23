"""400-claim leak, byte-restoration, and span P/R/F1 benchmark + 9 fault-injection controls."""

from __future__ import annotations

import hashlib
import json
import re
import time
import unicodedata
from typing import Any

from pii_proxy.corpus.oracle import validate_corpus_with_oracle
from pii_proxy.corpus.stats import (
    BOOTSTRAP_RESAMPLES,
    BOOTSTRAP_SEED_TAG,
    cluster_bootstrap_prf1,
    compute_prf1_point,
    wilson_95_interval,
)
from pii_proxy.corpus.types import (
    STRATA_SPEC,
    CorpusDocument,
    GeneratedCorpus,
    GoldSpan,
    RenderBuilder,
)
from pii_proxy.engine import (
    ENTITY_CLASSES,
    LeakGateBlocked,
    assemble_masked_result,
    build_rules_summary,
    detect_candidates,
    leak_gate,
    mask_bytes,
    normalize_ocr_digits,
    resolve_overlaps,
    restore_outbound,
    verify_input_roundtrip,
)

BENCHMARK_METHOD_ID = "claims.pii-masking.v1"


_VALID_VAULT_PLACEHOLDER_RE = re.compile(
    rb"\[(?:" + b"|".join(c.encode("ascii") for c in ENTITY_CLASSES) + rb")_[0-9]{2,3}\]"
)


def _blank_tokens(masked_bytes: bytes) -> bytes:
    return _VALID_VAULT_PLACEHOLDER_RE.sub(lambda m: b" " * (m.end() - m.start()), masked_bytes)


_BENCH_DATE_CURRENCY_RE = re.compile(
    r"\$[0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})?|"
    r"\b(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])\b|"
    r"\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12][0-9]|3[01])/(?:19|20)[0-9]{2}\b"
)


def count_outbound_gold_leaks(masked_bytes: bytes, gold_spans: tuple[GoldSpan, ...]) -> int:
    """Independent benchmark leak detector checking gold spans against unescaped masked bytes."""
    unmasked = _blank_tokens(masked_bytes)
    folded = unicodedata.normalize("NFKC", unmasked.decode("utf-8", errors="ignore")).casefold()
    joined_str = unmasked.decode("utf-8", errors="ignore").replace("-\r\n", "-").replace("-\n", "-")
    scrubbed_str = _BENCH_DATE_CURRENCY_RE.sub(" ", joined_str)
    token_digit_runs = re.findall(r"[0-9]{4,}", scrubbed_str)

    leaks = 0
    for span in gold_spans:
        if span.surface_utf8 in unmasked:
            leaks += 1
            continue
        surf_str = unicodedata.normalize("NFKC", span.surface_utf8.decode("utf-8")).casefold()
        if span.entity_class in ("PER", "EMAIL", "ADDR") and surf_str in folded:
            leaks += 1
            continue
        if span.entity_class in ("SSN", "BANK", "PHN", "CLM", "MED"):
            digits = "".join(ch for ch in normalize_ocr_digits(surf_str) if ch.isdigit())
            if len(digits) >= 4 and any(digits[-4:] in run for run in token_digit_runs):
                leaks += 1
    return leaks


def _build_fault_control_doc() -> CorpusDocument:
    b = RenderBuilder()
    b.text("Fault control notice under ")
    b.span("CLM", "WGM-CLM-2026-08419")
    b.text(" (loss date 2026-11-02; insured DOB ")
    b.span("DOB", "1978-03-14")
    b.text("): Insured claimant ")
    b.span("PER", "Elena V. Marlowe")
    b.text(", fax-wrapped SSN ")
    b.span("SSN", "384-\n00-9182", pool_key="384-00-9182")
    b.text(", garaged at ")
    b.span("ADDR", "742 N. Plankinton Ave, Apt 4B, Milwaukee, WI 53203")
    b.text(". Clinical chart ")
    b.span("MED", "MRN-8830419")
    b.text("; phone ")
    b.span("PHN", "(414) 555-0193")
    b.text("; email ")
    b.span("EMAIL", "e.marlowe78@example.invalid")
    b.text("; settlement ")
    b.span("BANK", "ABA 075000022 / Acct 4401992831")
    b.text(".")
    return b.build(
        doc_id="CLM-FAULT-CTRL",
        split="control",
        stratum="fault_injection",
        stratum_label="Rule-drop fault-injection control",
        title="9-class fault-injection control",
        template_family="control/fault_injection/v1",
    )


def run_fault_injection_controls() -> dict[str, Any]:
    """Run 9 rule-drop controls (CLM-FAULT-01..09) and verify 100% gate + scorer catch."""
    doc = _build_fault_control_doc()
    control_order = ("PER", "CLM", "DOB", "PHN", "EMAIL", "ADDR", "BANK", "MED", "SSN")
    controls_out: list[dict[str, Any]] = []
    blocked_n = 0
    flagged_n = 0

    for idx, dropped_cls in enumerate(control_order, start=1):
        cid = f"CLM-FAULT-{idx:02d}"
        kept = [c for c in detect_candidates(doc.raw_bytes) if c.entity_class != dropped_cls]
        partial = assemble_masked_result(doc.raw_bytes, resolve_overlaps(kept))
        leaked_spans = count_outbound_gold_leaks(partial.masked_bytes, doc.gold_spans)
        flagged = leaked_spans > 0
        if flagged:
            flagged_n += 1

        blocked = False
        trig_gate: str | None = None
        res_rule: str | None = None
        off_span = [0, 0]
        try:
            leak_gate(partial.masked_bytes, partial.vault)
        except LeakGateBlocked as exc:
            blocked = True
            blocked_n += 1
            trig_gate = exc.triggered_gate
            res_rule = exc.residual_rule_id
            off_span = [exc.masked_byte_offset[0], exc.masked_byte_offset[1]]

        controls_out.append(
            {
                "control_id": cid,
                "dropped_class": dropped_cls,
                "entity_class": dropped_cls,
                "flagged_by_scorer": flagged,
                "blocked_by_leak_gate": blocked,
                "http_status": 422 if blocked else 200,
                "error_code": "outbound_leak_blocked" if blocked else None,
                "triggered_gate": trig_gate,
                "residual_rule_id": res_rule,
                "masked_byte_offset": off_span,
                "bytes_crossed_model_boundary": 0 if blocked else len(partial.masked_bytes),
                "raw_identifier_logged": False,
            }
        )

    total = len(control_order)
    if blocked_n != total or flagged_n != total:
        raise RuntimeError(
            f"Fault controls failed: blocked={blocked_n}/{total} flagged={flagged_n}/{total}"
        )

    return {
        "schema": "claims.pii-fault-controls.v1",
        "total_controls": total,
        "blocked_by_leak_gate": blocked_n,
        "flagged_by_scorer": flagged_n,
        "catch_rate": 1.0,
        "controls": controls_out,
    }


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, round(pct * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 4)


def evaluate_corpus_split(corpus: GeneratedCorpus, *, split: str = "held-out") -> dict[str, Any]:
    """Run full CPU RE2 masking, leak-gate, restoration, and span P/R/F1 benchmark."""
    validate_corpus_with_oracle(corpus)
    docs = corpus.held_out if split == "held-out" else corpus.development
    fault_summary = run_fault_injection_controls()

    per_doc_counts: list[tuple[int, int, int]] = []
    cls_counts: dict[str, list[tuple[int, int, int]]] = {c: [] for c in ENTITY_CLASSES}
    stratum_counts: dict[str, list[tuple[int, int, int]]] = {str(s["key"]): [] for s in STRATA_SPEC}
    stratum_leaks: dict[str, int] = {str(s["key"]): 0 for s in STRATA_SPEC}

    outbound_leak_count = 0
    outbound_leak_documents = 0
    zero_leak_docs = 0
    gate_blocked_docs = 0
    roundtrip_exact = 0
    rules_restored_exact = 0
    latencies_ms: list[float] = []

    for doc in docs:
        t0 = time.perf_counter()
        masked = mask_bytes(doc.raw_bytes)
        try:
            leak_gate(masked.masked_bytes, masked.vault)
            gate_passed = True
        except LeakGateBlocked:
            gate_passed = False
            gate_blocked_docs += 1
        rules_masked = build_rules_summary(masked)
        restored_rules = restore_outbound(rules_masked, masked.vault)
        rt_ok = verify_input_roundtrip(doc.raw_bytes, masked.masked_bytes, masked.vault)
        latencies_ms.append((time.perf_counter() - t0) * 1000.0)

        referenced_tokens = [tok for tok in masked.vault if tok.encode("ascii") in rules_masked]
        rules_ok = _VALID_VAULT_PLACEHOLDER_RE.search(restored_rules) is None and all(
            masked.vault[tok] in restored_rules for tok in referenced_tokens
        )
        if rt_ok:
            roundtrip_exact += 1
        if rules_ok:
            rules_restored_exact += 1

        if gate_passed:
            doc_leaks = count_outbound_gold_leaks(masked.masked_bytes, doc.gold_spans)
            outbound_leak_count += doc_leaks
            stratum_leaks[doc.stratum] += doc_leaks
            if doc_leaks == 0:
                zero_leak_docs += 1
            else:
                outbound_leak_documents += 1
        else:
            zero_leak_docs += 1

        gold_set = {(s.entity_class, s.start_byte, s.end_byte) for s in doc.gold_spans}
        pred_set = {(s.entity_class, s.start_byte, s.end_byte) for s in masked.spans}
        tp = len(gold_set & pred_set)
        fp = len(pred_set - gold_set)
        fn = len(gold_set - pred_set)
        per_doc_counts.append((tp, fp, fn))
        stratum_counts[doc.stratum].append((tp, fp, fn))

        for cls in ENTITY_CLASSES:
            g_c = {x for x in gold_set if x[0] == cls}
            p_c = {x for x in pred_set if x[0] == cls}
            cls_counts[cls].append((len(g_c & p_c), len(p_c - g_c), len(g_c - p_c)))

    n_docs = len(docs)
    micro = cluster_bootstrap_prf1(tuple(per_doc_counts))
    by_class: dict[str, Any] = {}
    for cls in ENTITY_CLASSES:
        by_class[cls] = cluster_bootstrap_prf1(
            tuple(cls_counts[cls]), seed_tag=f"{BOOTSTRAP_SEED_TAG}:{cls}"
        )

    by_stratum: dict[str, Any] = {}
    for s_spec in STRATA_SPEC:
        s_key = str(s_spec["key"])
        rows = stratum_counts[s_key]
        tp_s = sum(r[0] for r in rows)
        fp_s = sum(r[1] for r in rows)
        fn_s = sum(r[2] for r in rows)
        p_pt, r_pt, f1_pt = compute_prf1_point(tp_s, fp_s, fn_s)
        by_stratum[s_key] = {
            "label": str(s_spec["label"]),
            "documents": len(rows),
            "outbound_leaks": stratum_leaks[s_key],
            "tp": tp_s,
            "fp": fp_s,
            "fn": fn_s,
            "precision": p_pt,
            "recall": r_pt,
            "f1": f1_pt,
        }

    total_gold_spans = int(micro["tp"]) + int(micro["fn"])
    lat_sorted = sorted(latencies_ms)
    core: dict[str, Any] = {
        "schema": "claims.pii-benchmark.v1",
        "method": BENCHMARK_METHOD_ID,
        "scope_note": (
            "In-distribution synthetic regression suite (generator and RE2 rules share one"
            " specification; see data/eval/ood-eval-report.v1.json for out-of-distribution recall)."
        ),
        "split": split,
        "corpus_manifest_sha256": corpus.manifest["manifest_sha256"],
        "bootstrap_resamples": BOOTSTRAP_RESAMPLES,
        "denominator": n_docs,
        "gold_spans_total": total_gold_spans,
        "outbound_leak_count": outbound_leak_count,
        "outbound_leak_spans": outbound_leak_count,
        "outbound_leak_documents": outbound_leak_documents,
        "outbound_leak_blocked_documents": gate_blocked_docs,
        "zero_leak_documents": zero_leak_docs,
        "outbound_leak_rate": {
            "point": round(outbound_leak_documents / n_docs, 6),
            "ci95_wilson": list(wilson_95_interval(outbound_leak_documents, n_docs)),
        },
        "zero_leak_rate": {
            "point": round(zero_leak_docs / n_docs, 6),
            "ci95_wilson": list(wilson_95_interval(zero_leak_docs, n_docs)),
        },
        "recall_in_distribution_rule_of_three_95_lower": {
            "span_level": round(1.0 - 3.0 / max(1, total_gold_spans), 6),
            "document_level": round(1.0 - 3.0 / max(1, n_docs), 6),
        },
        "input_roundtrip_exact_count": roundtrip_exact,
        "input_roundtrip_rate": {
            "point": round(roundtrip_exact / n_docs, 6),
            "ci95_wilson": list(wilson_95_interval(roundtrip_exact, n_docs)),
        },
        "rules_restoration_exact_count": rules_restored_exact,
        "fault_injection_controls": {
            "total": fault_summary["total_controls"],
            "caught": fault_summary["blocked_by_leak_gate"],
            "catch_rate": fault_summary["catch_rate"],
        },
        "micro": micro,
        "by_class": by_class,
        "by_stratum": by_stratum,
    }
    core_bytes = json.dumps(core, sort_keys=True, separators=(",", ":")).encode("utf-8")
    core_sha = hashlib.sha256(core_bytes).hexdigest()
    return {
        **core,
        "deterministic_core_sha256": core_sha,
        "latency_ms": {
            "p50": _percentile(lat_sorted, 0.50),
            "p95": _percentile(lat_sorted, 0.95),
            "p99": _percentile(lat_sorted, 0.99),
            "note": (
                "Host-dependent single-worker CPU google-re2 mask + lexical leak_gate + rules +"
                " restore wall time over 400 claims (excluded from deterministic_core_sha256)"
            ),
        },
    }
