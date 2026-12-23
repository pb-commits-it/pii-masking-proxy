"""Out-of-distribution (OOD) and PII-free clean-negative evaluation suite."""

from __future__ import annotations

import hashlib
import json
import random
import re
import unicodedata
from collections import defaultdict
from pathlib import Path
from typing import Any

from pii_proxy.corpus.stats import wilson_95_interval
from pii_proxy.engine import (
    LeakGateBlocked,
    assemble_masked_result,
    blank_exact_vault_tokens,
    detect_candidates,
    leak_gate,
    mask_bytes,
    resolve_overlaps,
    verify_input_roundtrip,
)

DEFAULT_OOD_INPUTS = Path("data/eval/ood-handwritten.v1.json")
DEFAULT_CLEAN_INPUTS = Path("data/eval/clean-negatives.v1.json")
DEFAULT_OOD_REPORT = Path("data/eval/ood-eval-report.v1.json")

_DIGIT_RUN4_RE = re.compile(r"[0-9]{4,}")
_NARROW_MUTATION_RULES: tuple[str, ...] = (
    "SSN_SEP",
    "SSN_CUED",
    "EMAIL_STD",
    "PHN_NANP",
    "PHN_CUED10",
    "MED_CUED",
    "BANK_COMBO",
    "DOB_SLASH",
    "PER_ROLE",
    "ADDR_STREET",
)


def _target_survived(unmasked_text: str, target_surface: str) -> bool:
    if target_surface in unmasked_text or target_surface.casefold() in unmasked_text.casefold():
        return True
    norm_unmasked = unicodedata.normalize("NFKC", unmasked_text)
    norm_target = unicodedata.normalize("NFKC", target_surface)
    if norm_target in norm_unmasked or norm_target.casefold() in norm_unmasked.casefold():
        return True
    masked_runs = _DIGIT_RUN4_RE.findall(norm_unmasked)
    target_runs = _DIGIT_RUN4_RE.findall(norm_target)
    return any(t_run in m_run for t_run in target_runs for m_run in masked_runs)


def evaluate_ood_and_negatives(
    *,
    ood_path: Path = DEFAULT_OOD_INPUTS,
    clean_path: Path = DEFAULT_CLEAN_INPUTS,
) -> dict[str, Any]:
    ood_doc = json.loads(ood_path.read_text(encoding="utf-8"))
    clean_doc = json.loads(clean_path.read_text(encoding="utf-8"))

    ood_items: list[dict[str, Any]] = list(ood_doc["items"])
    clean_items: list[dict[str, Any]] = list(clean_doc["items"])
    homonym_items: list[dict[str, Any]] = list(clean_doc.get("homonym_items", []))

    total_targets = 0
    masked_targets = 0
    leaked_targets = 0
    fully_masked_items = 0
    gate_blocked_items = 0
    leaked_items = 0
    roundtrip_exact_items = 0

    cat_totals: dict[str, dict[str, int]] = defaultdict(
        lambda: {
            "items": 0,
            "fully_masked": 0,
            "gate_blocked": 0,
            "leaked": 0,
            "targets": 0,
            "targets_masked": 0,
        }
    )
    item_rows: list[dict[str, Any]] = []

    mutation_trials = 0
    mutation_caught = 0

    for entry in ood_items:
        item_id = str(entry["id"])
        cat = str(entry["category"])
        text = str(entry["text"])
        expected = list(entry["expected_pii"])
        raw = text.encode("utf-8")

        res = mask_bytes(raw)
        if verify_input_roundtrip(raw, res.masked_bytes, res.vault):
            roundtrip_exact_items += 1

        unmasked_str = blank_exact_vault_tokens(res.masked_bytes, res.vault).decode(
            "utf-8", "ignore"
        )
        survived: list[str] = []
        for tgt in expected:
            surf = str(tgt["surface"])
            total_targets += 1
            cat_totals[cat]["targets"] += 1
            if _target_survived(unmasked_str, surf):
                survived.append(surf)
            else:
                masked_targets += 1
                cat_totals[cat]["targets_masked"] += 1

        try:
            leak_gate(res.masked_bytes, res.vault)
            gate_blocked = False
            gate_rule: str | None = None
        except LeakGateBlocked as exc:
            gate_blocked = True
            gate_rule = exc.residual_rule_id

        is_fully_masked = len(survived) == 0
        leaked_boundary = (not is_fully_masked) and (not gate_blocked)

        cat_totals[cat]["items"] += 1
        if is_fully_masked:
            fully_masked_items += 1
            cat_totals[cat]["fully_masked"] += 1
            kept_cands = [
                c for c in detect_candidates(raw) if c.rule_id not in _NARROW_MUTATION_RULES
            ]
            narrowed = assemble_masked_result(raw, resolve_overlaps(kept_cands))
            narrow_unmasked = blank_exact_vault_tokens(
                narrowed.masked_bytes, narrowed.vault
            ).decode("utf-8", "ignore")
            if any(_target_survived(narrow_unmasked, str(t["surface"])) for t in expected):
                mutation_trials += 1
                try:
                    leak_gate(narrowed.masked_bytes, narrowed.vault)
                except LeakGateBlocked:
                    mutation_caught += 1
        if gate_blocked:
            gate_blocked_items += 1
            cat_totals[cat]["gate_blocked"] += 1
        if leaked_boundary:
            leaked_items += 1
            leaked_targets += len(survived)
            cat_totals[cat]["leaked"] += 1

        item_rows.append(
            {
                "id": item_id,
                "category": cat,
                "fully_masked": is_fully_masked,
                "gate_blocked": gate_blocked,
                "gate_rule": gate_rule,
                "leaked_across_boundary": leaked_boundary,
                "survived_count": len(survived),
            }
        )

    # 1. Author-written in-sample clean negatives (NEG-01..NEG-40)
    clean_overmasked = 0
    clean_false_blocked = 0
    for c_item in clean_items:
        c_raw = str(c_item["text"]).encode("utf-8")
        c_res = mask_bytes(c_raw)
        if len(c_res.spans) > 0:
            clean_overmasked += 1
        try:
            leak_gate(c_res.masked_bytes, c_res.vault)
        except LeakGateBlocked:
            clean_false_blocked += 1

    # 2. Cue-word homonym & Title-Case clean traps (HOM-01..HOM-30)
    hom_overmasked_items = 0
    hom_false_blocked_items = 0
    hom_affected_items = 0
    for h_item in homonym_items:
        h_raw = str(h_item["text"]).encode("utf-8")
        h_res = mask_bytes(h_raw)
        was_overmasked = len(h_res.spans) > 0
        if was_overmasked:
            hom_overmasked_items += 1
        was_blocked = False
        try:
            leak_gate(h_res.masked_bytes, h_res.vault)
        except LeakGateBlocked:
            was_blocked = True
            hom_false_blocked_items += 1
        if was_overmasked or was_blocked:
            hom_affected_items += 1

    rng = random.Random(20260601)
    templates_9 = (
        "Body shop invoice number {n} received; estimate under review.",
        "Waiting on part {n} from the supplier.",
        "Estimating desk logged batch {n}.",
        "Continuing review of file {n}.",
        "Reference {n} attached to the repair estimate.",
    )
    templates_10 = (
        "Body shop invoice number {n} received; estimate under review.",
        "Hotel folio {n} for the rental stay.",
        "Vehicle recall campaign {n} applies.",
        "Each roof facet measured {n} sq mm on aerial lidar.",
        "Reached shop manager regarding ticket {n}.",
    )
    trials_per_tpl = 200
    inv_trials = trials_per_tpl * len(templates_9)
    inv9_blocked = 0
    inv10_blocked = 0
    inv_overmasked = 0
    for tpl9 in templates_9:
        for _ in range(trials_per_tpl):
            n9 = "".join(rng.choice("0123456789") for _ in range(9))
            r9 = mask_bytes(tpl9.format(n=n9).encode())
            if len(r9.spans) > 0:
                inv_overmasked += 1
            try:
                leak_gate(r9.masked_bytes, r9.vault)
            except LeakGateBlocked:
                inv9_blocked += 1
    for tpl10 in templates_10:
        for _ in range(trials_per_tpl):
            lead = rng.choice("123456789")
            n10 = lead + "".join(rng.choice("0123456789") for _ in range(9))
            r10 = mask_bytes(tpl10.format(n=n10).encode())
            if len(r10.spans) > 0:
                inv_overmasked += 1
            try:
                leak_gate(r10.masked_bytes, r10.vault)
            except LeakGateBlocked:
                inv10_blocked += 1

    # Untuned cue-word homonym random-digit stress (6 x 200 = 1,200 per width = 2,400 total)
    homonym_9 = (
        "Tin roof replaced; contractor reference {n}.",
        "Routing to the subrogation desk, file {n}.",
        "ABA review meeting minutes item {n}.",
        "Routing slip {n} archived in batch.",
        "SSN field left blank; archive reference {n}.",
        "Settlement check {n} cleared reconciliation.",
    )
    homonym_10 = (
        "Provider tax file {n} archived.",
        "Physician group contract {n} signed.",
        "Attending conference registration {n} paid.",
        "Mobile crane rental quote {n} approved.",
        "Cell tower outage ticket {n} closed.",
        "Callback queue item {n} resolved.",
    )
    hom_rng = random.Random(4242)
    hom_trials = trials_per_tpl * len(homonym_9)
    hom9_blocked = 0
    hom10_blocked = 0
    hom_overmasked = 0
    for h_tpl9 in homonym_9:
        for _ in range(trials_per_tpl):
            n9 = "".join(hom_rng.choice("0123456789") for _ in range(9))
            hr9 = mask_bytes(h_tpl9.format(n=n9).encode())
            if len(hr9.spans) > 0:
                hom_overmasked += 1
            try:
                leak_gate(hr9.masked_bytes, hr9.vault)
            except LeakGateBlocked:
                hom9_blocked += 1
    for h_tpl10 in homonym_10:
        for _ in range(trials_per_tpl):
            lead = hom_rng.choice("123456789")
            n10 = lead + "".join(hom_rng.choice("0123456789") for _ in range(9))
            hr10 = mask_bytes(h_tpl10.format(n=n10).encode())
            if len(hr10.spans) > 0:
                hom_overmasked += 1
            try:
                leak_gate(hr10.masked_bytes, hr10.vault)
            except LeakGateBlocked:
                hom10_blocked += 1

    n_ood = len(ood_items)
    n_clean = len(clean_items)
    n_hom = len(homonym_items)
    unmasked_items = n_ood - fully_masked_items
    gate_caught_unmasked = sum(
        1 for r in item_rows if (not r["fully_masked"]) and r["gate_blocked"]
    )

    report: dict[str, Any] = {
        "schema": "claims.pii-ood-eval.v1",
        "ood": {
            "items_total": n_ood,
            "targets_total": total_targets,
            "targets_masked": masked_targets,
            "target_recall": {
                "point": round(masked_targets / total_targets, 6),
                "ci95_wilson": list(wilson_95_interval(masked_targets, total_targets)),
            },
            "fully_masked_items": fully_masked_items,
            "fully_masked_rate": {
                "point": round(fully_masked_items / n_ood, 6),
                "ci95_wilson": list(wilson_95_interval(fully_masked_items, n_ood)),
            },
            "unmasked_items": unmasked_items,
            "gate_caught_among_unmasked": gate_caught_unmasked,
            "gate_blocked_items_total": gate_blocked_items,
            "leaked_items": leaked_items,
            "leaked_targets": leaked_targets,
            "boundary_leak_rate": {
                "point": round(leaked_items / n_ood, 6),
                "ci95_wilson": list(wilson_95_interval(leaked_items, n_ood)),
            },
            "roundtrip_exact_items": roundtrip_exact_items,
            "pattern_narrowing_mutations": {
                "trials": mutation_trials,
                "caught_by_independent_gate": mutation_caught,
                "catch_rate": round(mutation_caught / mutation_trials, 6)
                if mutation_trials
                else 0.0,
            },
            "by_category": dict(sorted(cat_totals.items())),
            "items": item_rows,
        },
        "clean_negatives": {
            "in_sample_author_written": True,
            "items_total": n_clean,
            "overmasked_items": clean_overmasked,
            "overmask_rate": {
                "point": round(clean_overmasked / n_clean, 6),
                "ci95_wilson": list(wilson_95_interval(clean_overmasked, n_clean)),
            },
            "false_blocked_items": clean_false_blocked,
            "false_block_rate": {
                "point": round(clean_false_blocked / n_clean, 6),
                "ci95_wilson": list(wilson_95_interval(clean_false_blocked, n_clean)),
            },
            "synthetic_invoice_stress": {
                "in_sample_templates": True,
                "trials_per_width": inv_trials,
                "total_trials": inv_trials * 2,
                "invoice_overmasked_total": inv_overmasked,
                "invoice_9digit_false_blocks": inv9_blocked,
                "invoice_9digit_false_block_rate": round(inv9_blocked / inv_trials, 6),
                "invoice_10digit_false_blocks": inv10_blocked,
                "invoice_10digit_false_block_rate": round(inv10_blocked / inv_trials, 6),
            },
            "untuned_homonym_probes": {
                "items_total": n_hom,
                "overmasked_items": hom_overmasked_items,
                "overmask_rate": {
                    "point": round(hom_overmasked_items / n_hom, 6) if n_hom else 0.0,
                    "ci95_wilson": list(wilson_95_interval(hom_overmasked_items, n_hom))
                    if n_hom
                    else [0.0, 0.0],
                },
                "false_blocked_items": hom_false_blocked_items,
                "false_block_rate": {
                    "point": round(hom_false_blocked_items / n_hom, 6) if n_hom else 0.0,
                    "ci95_wilson": list(wilson_95_interval(hom_false_blocked_items, n_hom))
                    if n_hom
                    else [0.0, 0.0],
                },
                "affected_items": hom_affected_items,
                "affected_rate": {
                    "point": round(hom_affected_items / n_hom, 6) if n_hom else 0.0,
                    "ci95_wilson": list(wilson_95_interval(hom_affected_items, n_hom))
                    if n_hom
                    else [0.0, 0.0],
                },
                "random_digit_trials": {
                    "trials_per_width": hom_trials,
                    "total_trials": hom_trials * 2,
                    "homonym_9digit_false_blocks": hom9_blocked,
                    "homonym_9digit_false_block_rate": round(hom9_blocked / hom_trials, 6),
                    "homonym_10digit_false_blocks": hom10_blocked,
                    "homonym_10digit_false_block_rate": round(hom10_blocked / hom_trials, 6),
                    "homonym_overmasked_total": hom_overmasked,
                },
            },
        },
    }
    digest = hashlib.sha256(
        json.dumps(report, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()
    report["report_sha256"] = digest
    return report
