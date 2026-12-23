"""Entry point for fieldkit.recorded_methods: claims.pii-masking.v1 + verify_bundle."""

from __future__ import annotations

import hashlib
import re
from pathlib import Path
from typing import Any

from fieldkit.common import InvalidArtifact, read_json, reject_oracle, reject_private
from fieldkit.recorded import verify as fieldkit_verify

from pii_proxy.corpus import (
    BENCHMARK_METHOD_ID,
    count_outbound_gold_leaks,
    evaluate_corpus_split,
    generate_corpus,
)
from pii_proxy.engine import (
    RestorationError,
    leak_gate,
    mask_bytes,
    restore_outbound_with_count,
    verify_input_roundtrip,
)
from pii_proxy.record.runner import parse_sse_stream

_SHA256_HEX_RE = re.compile(rb"\b[0-9a-f]{64}\b")


def _read_ref_obj(contents: dict[str, bytes], ref: Any) -> dict[str, Any]:
    if not isinstance(ref, dict) or set(ref) != {"file"} or ref["file"] not in contents:
        raise InvalidArtifact("Invalid or unlisted file reference")
    doc = read_json(contents[ref["file"]])
    if not isinstance(doc, dict):
        raise InvalidArtifact("Expected JSON object")
    reject_private(doc)
    return doc


def verify_claims_pii_masking_v1(
    manifest: dict[str, Any], contents: dict[str, bytes]
) -> dict[str, Any]:
    """Re-verify 24 preset requests, zero-canary bodies, restoration, and 400-claim core."""
    corpus = generate_corpus()
    presets = corpus.presets
    expected_cases = [{"id": p.doc_id, "split": "held-out"} for p in presets]
    if manifest["evaluation"]["cases"] != expected_cases:
        raise InvalidArtifact("Declared preset cases mismatch P-01..P-24")

    # 1. Zero-canary audit across ALL bundle files + >=4-digit check across all bodies/*
    all_gold_spans = tuple(sp for p in presets for sp in p.gold_spans)
    for rel_path, body_bytes in contents.items():
        scrubbed_hashes = _SHA256_HEX_RE.sub(b" " * 64, body_bytes)
        if rel_path.startswith("bodies/"):
            if count_outbound_gold_leaks(scrubbed_hashes, all_gold_spans) > 0:
                raise InvalidArtifact(f"Raw preset canary leaked into bundle body: {rel_path}")
        else:
            for sp in all_gold_spans:
                if sp.surface_utf8 in scrubbed_hashes:
                    raise InvalidArtifact(f"Raw preset canary leaked into bundle file: {rel_path}")

    raw_eval = _read_ref_obj(contents, manifest["evaluation"]["raw"])
    report_doc = _read_ref_obj(contents, raw_eval.get("benchmark_report"))
    recomputed_bench = evaluate_corpus_split(corpus, split="held-out")
    if report_doc.get("deterministic_core_sha256") != recomputed_bench["deterministic_core_sha256"]:
        raise InvalidArtifact("Bundled 400-claim benchmark report SHA-256 mismatch")

    recorded = bool(manifest["labels"]["recorded"])
    timing_attempt = manifest["payload"]["timing"]["attempt"]
    if not recorded:
        if timing_attempt["model_seconds"]["value"] is not None:
            raise InvalidArtifact("Sample bundle must not fabricate model_seconds timing")
    elif timing_attempt["model_seconds"]["value"] is None:
        raise InvalidArtifact("Recorded bundle requires measured model_seconds")

    reqs = manifest["payload"]["input"]["requests"]
    resps = manifest["payload"]["output"]["responses"]
    if len(reqs) != len(presets) or len(resps) != len(presets):
        raise InvalidArtifact("Request/response count mismatch against 24 presets")

    preset_outcomes = raw_eval.get("preset_outcomes")
    if not isinstance(preset_outcomes, list) or len(preset_outcomes) != len(presets):
        raise InvalidArtifact("Malformed preset_outcomes in scoring file")

    roundtrip_ok_count = 0
    outbound_restored_count = 0
    total_resolved_tokens = 0
    total_engine_tokens = 0

    for idx, preset in enumerate(presets):
        masked = mask_bytes(preset.raw_bytes)
        leak_gate(masked.masked_bytes, masked.vault)
        expected_masked_str = masked.masked_bytes.decode("utf-8")

        req_doc = _read_ref_obj(contents, reqs[idx]["received"])
        reject_oracle(req_doc)
        msgs = req_doc.get("messages")
        if (
            not isinstance(msgs, list)
            or len(msgs) < 2
            or msgs[-1].get("content") != expected_masked_str
        ):
            raise InvalidArtifact(f"Request body masked prompt mismatch on {preset.doc_id}")

        sse_rel = resps[idx]["upstream"]["file"]
        sse_bytes = contents[sse_rel]
        try:
            reply_masked, _, p_tok, c_tok = parse_sse_stream(sse_bytes)
        except ValueError as exc:
            raise InvalidArtifact(f"Malformed SSE body on {preset.doc_id}") from exc
        if resps[idx]["display_text"] != reply_masked:
            raise InvalidArtifact(f"display_text mismatch against SSE stream on {preset.doc_id}")

        try:
            restored_bytes, resolved_n = restore_outbound_with_count(
                reply_masked.encode("utf-8"), masked.vault
            )
        except RestorationError as exc:
            raise InvalidArtifact(f"Outbound restoration failed on {preset.doc_id}") from exc

        if verify_input_roundtrip(preset.raw_bytes, masked.masked_bytes, masked.vault):
            roundtrip_ok_count += 1
        outbound_restored_count += 1
        total_resolved_tokens += resolved_n
        if recorded:
            total_engine_tokens += int(p_tok or 0) + int(c_tok or 0)

        out_row = preset_outcomes[idx]
        if (
            out_row.get("preset_id") != preset.doc_id
            or out_row.get("masked_sha256") != masked.masked_sha256
            or out_row.get("restored_sha256") != hashlib.sha256(restored_bytes).hexdigest()
        ):
            raise InvalidArtifact(f"Preset score sidecar mismatch on {preset.doc_id}")

    if recorded and manifest["payload"]["tokens"]["engine"]["value"] != total_engine_tokens:
        raise InvalidArtifact("Engine token sum mismatch against SSE usage chunks")

    return {
        "method": BENCHMARK_METHOD_ID,
        "unit": "presets",
        "denominator": len(presets),
        "presets_denominator": len(presets),
        "presets_input_roundtrip_exact": roundtrip_ok_count,
        "presets_outbound_restored": outbound_restored_count,
        "presets_resolved_tokens": total_resolved_tokens,
        "zero_canary_bodies": True,
        "held_out_denominator": recomputed_bench["denominator"],
        "held_out_outbound_leaks": recomputed_bench["outbound_leak_count"],
        "held_out_fault_controls_caught": recomputed_bench["fault_injection_controls"]["caught"],
        "benchmark_core_sha256": recomputed_bench["deterministic_core_sha256"],
    }


def verify_bundle(manifest_path: Path) -> dict[str, Any]:
    verified = fieldkit_verify(manifest_path)
    agg = verified.manifest["evaluation"]["aggregates"]
    return {
        "status": "OK",
        "manifest_sha256": verified.manifest_sha256,
        "schema": verified.manifest["schema"],
        "recorded": bool(verified.manifest["labels"]["recorded"]),
        "presets_verified": int(agg["presets_outbound_restored"]),
        "zero_canary_bodies": bool(agg["zero_canary_bodies"]),
        "benchmark_core_sha256": str(agg["benchmark_core_sha256"]),
    }
