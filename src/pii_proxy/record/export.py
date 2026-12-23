"""Allowlisted field.recorded-run.v1 / field.example-run.v1 (llm.chat.v1) bundle exporter."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from fieldkit.common import canonical, digest, references

from pii_proxy.corpus import BENCHMARK_METHOD_ID, evaluate_corpus_split, generate_corpus
from pii_proxy.record.verify_plugin import verify_bundle, verify_claims_pii_masking_v1


def _metric_slot(
    value: float | int | None, unit: str, provenance: str, reason: str | None
) -> dict[str, Any]:
    return {"value": value, "unit": unit, "provenance": provenance, "reason": reason}


def export_bundle(
    *, raw_dir: Path, bundles_dir: Path, write_latest: bool = False
) -> dict[str, Any]:
    raw_meta = json.loads((raw_dir / "raw_run.json").read_text(encoding="utf-8"))
    recorded = bool(raw_meta["recorded"])
    commitments = raw_meta["commitments"]
    records: list[dict[str, Any]] = list(raw_meta["records"])
    corpus = generate_corpus()
    bench = evaluate_corpus_split(corpus, split="held-out")

    material: dict[str, bytes] = {}
    file_entries: list[dict[str, Any]] = []

    def add_blob(subdir: str, ext: str, role: str, mime: str, body: bytes) -> str:
        h = digest(body)
        rel = f"{subdir}/{h}{ext}"
        if rel not in material:
            refs = (
                sorted(references(json.loads(body.decode("utf-8"))))
                if mime == "application/json"
                else []
            )
            material[rel] = body
            file_entries.append(
                {
                    "path": rel,
                    "role": role,
                    "mime": mime,
                    "bytes": len(body),
                    "sha256": h,
                    "source_sha256": h,
                    "projection": "field.projection.v1",
                    "references": refs,
                }
            )
        return rel

    # Presets index (strictly masked_text + hashes + class_counts, ZERO raw PII)
    presets_items: list[dict[str, Any]] = []
    req_order: list[dict[str, Any]] = []
    resp_order: list[dict[str, Any]] = []
    timing_reqs: list[dict[str, Any]] = []
    preset_outcomes: list[dict[str, Any]] = []
    trace_events: list[dict[str, Any]] = []
    total_engine_toks = 0
    total_model_ms = 0.0
    seq_no = 0

    sample_reason = "Standalone sample fixture; not a model run."
    unav_ms = _metric_slot(None, "ms", "sample-fixture", sample_reason)

    for rec_item in records:
        order = int(rec_item["order"])
        pid = str(rec_item["preset_id"])
        req_bytes = (raw_dir / "bodies" / f"{rec_item['request_sha256']}.json").read_bytes()
        sse_bytes = (raw_dir / "bodies" / f"{rec_item['response_sse_sha256']}.sse").read_bytes()

        req_rel = add_blob("bodies", ".json", "request", "application/json", req_bytes)
        sse_rel = add_blob("bodies", ".sse", "response", "text/event-stream", sse_bytes)
        deliv_rel = add_blob(
            "bodies",
            ".json",
            "delivered",
            "application/json",
            canonical(
                {
                    "preset_id": pid,
                    "restored_sha256": rec_item["restored_sha256"],
                    "resolved_tokens": rec_item["resolved_tokens"],
                    "status": "restored_exact",
                }
            ),
        )
        req_order.append(
            {"order": order, "received": {"file": req_rel}, "forwarded": {"file": req_rel}}
        )
        resp_order.append(
            {
                "order": order,
                "upstream": {"file": sse_rel},
                "delivered": {"file": deliv_rel},
                "finish_reason": rec_item["finish_reason"],
                "display_text": rec_item["assistant_masked_text"],
                "tool_calls": [],
            }
        )
        presets_items.append(
            {
                "preset_id": pid,
                "stratum": rec_item["stratum"],
                "title": rec_item["title"],
                "raw_sha256": rec_item["raw_sha256"],
                "masked_sha256": rec_item["masked_sha256"],
                "masked_text": rec_item["masked_text"],
                "assistant_masked_text": rec_item["assistant_masked_text"],
                "restored_sha256": rec_item["restored_sha256"],
                "resolved_tokens": rec_item["resolved_tokens"],
                "class_counts": rec_item["class_counts"],
            }
        )
        preset_outcomes.append(
            {
                "preset_id": pid,
                "masked_sha256": rec_item["masked_sha256"],
                "restored_sha256": rec_item["restored_sha256"],
                "resolved_tokens": rec_item["resolved_tokens"],
                "evidence": [{"file": sse_rel}],
            }
        )
        state_lbl = "recorded" if recorded else "example"
        trace_events.append(
            {"sequence": seq_no, "kind": "request", "source": {"file": req_rel}, "state": state_lbl}
        )
        seq_no += 1
        trace_events.append(
            {
                "sequence": seq_no,
                "kind": "result",
                "source": {"file": deliv_rel},
                "state": state_lbl,
            }
        )
        seq_no += 1

        if recorded:
            t_ms = float(rec_item["total_ms"])
            ttft = float(rec_item["ttft_ms"])
            dec = float(rec_item["decode_ms"])
            total_model_ms += t_ms
            total_engine_toks += int(rec_item["prompt_tokens"]) + int(rec_item["completion_tokens"])
            timing_reqs.append(
                {
                    "received_ns": rec_item["received_ns"],
                    "delivered_ns": rec_item["delivered_ns"],
                    "queue_ms": _metric_slot(0.0, "ms", "loopback-client", None),
                    "ttft_ms": _metric_slot(ttft, "ms", "loopback-sse", None),
                    "decode_ms": _metric_slot(dec, "ms", "loopback-sse", None),
                    "engine_ms": _metric_slot(t_ms, "ms", "loopback-sse", None),
                    "delivery_ms": _metric_slot(t_ms, "ms", "loopback-client", None),
                    "total_ms": _metric_slot(t_ms, "ms", "loopback-client", None),
                    "held_ms": _metric_slot(0.0, "ms", "loopback-client", None),
                }
            )
        else:
            timing_reqs.append(
                {
                    "received_ns": None,
                    "delivered_ns": None,
                    "queue_ms": unav_ms,
                    "ttft_ms": unav_ms,
                    "decode_ms": unav_ms,
                    "engine_ms": unav_ms,
                    "delivery_ms": unav_ms,
                    "total_ms": unav_ms,
                    "held_ms": unav_ms,
                }
            )

    presets_rel = add_blob(
        "presets", ".json", "fixture", "application/json", canonical({"presets": presets_items})
    )
    report_rel = add_blob("report", ".json", "scoring", "application/json", canonical(bench))
    scoring_doc = {
        "schema": "claims.pii-bundle-score.v1",
        "benchmark_report": {"file": report_rel},
        "preset_outcomes": preset_outcomes,
    }
    scoring_rel = add_blob(
        "scoring", ".json", "scoring", "application/json", canonical(scoring_doc)
    )
    trace_proj_rel = add_blob(
        "traces",
        ".json",
        "trace",
        "application/json",
        canonical({"schema": "field.trace.v1", "events": trace_events}),
    )

    model_cfg = commitments["model"]
    if recorded:
        m_sec = round(total_model_ms / 1000.0, 4)
        w_sec = float(raw_meta.get("wall_seconds") or m_sec)
        attempt_timing = {
            "active_seconds": _metric_slot(m_sec, "s", "loopback-sse", None),
            "wall_seconds": _metric_slot(w_sec, "s", "loopback-wall", None),
            "model_seconds": _metric_slot(m_sec, "s", "loopback-sse", None),
            "tool_wait_seconds": _metric_slot(0.0, "s", "loopback-sse", None),
            "overhead_seconds": _metric_slot(
                round(max(0.0, w_sec - m_sec), 4), "s", "loopback-wall", None
            ),
        }
        tokens_block: dict[str, Any] = {
            "engine": _metric_slot(total_engine_toks, "tokens", "sse-usage", None),
            "reference": _metric_slot(
                None, "tokens", "unavailable", "Engine SSE usage authoritative"
            ),
            "tokenizer": str(model_cfg["model_id"]),
            "method": "sse-usage",
        }
        identity: dict[str, Any] = {
            "run_id": "pii-proxy-qwen3-8b-presets-v1",
            "engagement": "weatherglass-mutual-claims-intake",
            "project": "pii-masking-proxy",
            "scenario": "24-preset-masked-adjuster-triage",
            "recorded_at": str(raw_meta["recorded_at"]),
            "profile": "llm.chat.v1",
        }
        labels: dict[str, Any] = {
            "recorded": True,
            "synthetic": True,
            "fictional_client": True,
            "kind": "model",
        }
        model_card: dict[str, Any] = {
            "family": model_cfg["family"],
            "variant": model_cfg["variant"],
            "origin": "huggingface",
            "repository": model_cfg["hf_repository"],
            "revision": None,
            "publisher_card": None,
            "weights": [],
            "source_status": "unavailable",
            "unavailable_reason": "Publisher card not bundled; GGUF Q4_K_M configuration recorded.",
        }
        quant_block: dict[str, Any] = {
            "format": "GGUF",
            "scheme": "Q4_K_M",
            "bits_per_weight": 4.5,
            "reason": None,
        }
        placement = "one 12 GB RTX 5070 (loopback llama-server)"
        ev_kind = "captured"
        run_schema = "field.recorded-run.v1"
    else:
        unav_s = _metric_slot(None, "s", "sample-fixture", sample_reason)
        attempt_timing = {
            "active_seconds": unav_s,
            "wall_seconds": unav_s,
            "model_seconds": unav_s,
            "tool_wait_seconds": unav_s,
            "overhead_seconds": unav_s,
        }
        tokens_block = {
            "engine": _metric_slot(None, "tokens", "sample-fixture", sample_reason),
            "reference": _metric_slot(None, "tokens", "sample-fixture", sample_reason),
            "tokenizer": None,
            "method": "sample-fixture",
        }
        identity = {
            "run_id": "example-claims-pii-v1-presets",
            "engagement": "weatherglass-mutual-claims-intake",
            "project": "pii-masking-proxy",
            "scenario": "24-preset-sample-walkthrough",
            "recorded_at": None,
            "recorded_at_unavailable_reason": sample_reason,
            "profile": "llm.chat.v1",
        }
        labels = {
            "recorded": False,
            "example": True,
            "synthetic": True,
            "fictional_client": True,
            "kind": "model",
        }
        model_card = {
            "family": "synthetic-sample",
            "variant": "sample-claims-draft-v1",
            "origin": "deterministic-sample",
            "repository": None,
            "revision": None,
            "publisher_card": None,
            "weights": [],
            "source_status": "example",
            "unavailable_reason": sample_reason,
        }
        quant_block = {
            "format": None,
            "scheme": None,
            "bits_per_weight": None,
            "reason": sample_reason,
        }
        placement = "Standalone deterministic sample (no GPU)"
        ev_kind = "example"
        run_schema = "field.example-run.v1"

    ordered_files = sorted(file_entries, key=lambda e: str(e["path"]))
    cases_decl = [{"id": str(r["preset_id"]), "split": "held-out"} for r in records]
    manifest: dict[str, Any] = {
        "schema": run_schema,
        "identity": identity,
        "labels": labels,
        "provenance": {
            "source_commit": "0" * 40,
            "build_commit": "0" * 40,
            "generator": "pii-proxy/claims-pii-v1",
            "public_seed": str(commitments["corpus"]["seed_name"]),
            "fixture_manifest_sha256": str(commitments["corpus"]["manifest_sha256"]),
            "recorder": "pii-proxy-recorder/0.1.0",
            "exporter": "field.projection.v1",
            "scorer": BENCHMARK_METHOD_ID,
            "source_schemas": [{"schema": "chat.request.v1", "version": "1.0.0"}],
            "ci_url": None,
            "ci_attempt": None,
            "ci_unavailable_reason": "Offline local export.",
            "evidence_kind": ev_kind,
            "runtime": {"python": None, "sqlite": None, "platform": ev_kind},
        },
        "files": ordered_files,
        "evaluation": {
            "method": BENCHMARK_METHOD_ID,
            "cases": cases_decl,
            "raw": {"file": scoring_rel},
            "aggregates": {},
        },
        "payload": {
            "profile": "llm.chat.v1",
            "source_run_id": identity["run_id"],
            "source_attempt_ids": [f"attempt-{r['preset_id']}" for r in records],
            "input": {"ticket": {"file": presets_rel}, "requests": req_order},
            "output": {"state": "completed", "error": None, "responses": resp_order},
            "model_card": model_card,
            "engine": {
                "name": str(raw_meta["engine"]["name"]),
                "version": str(raw_meta["engine"]["version"]),
                "build": str(raw_meta["engine"]["build"]),
                "base_commit": None,
                "patch_digest": None,
                "modified": False,
            },
            "configuration": {
                "quantization": quant_block,
                "placement": placement,
                "context_limit": 8192,
                "output_limit": 512,
                "sampling": {"temperature": 0, "top_p": 1, "seed": 0},
                "cache": None,
                "reasoning": "disabled" if recorded else None,
            },
            "timing": {"requests": timing_reqs, "attempt": attempt_timing},
            "tokens": tokens_block,
            "energy": [],
            "ticket_score": {"file": scoring_rel},
            "trace": {
                "schema": "field.trace.v1",
                "events": trace_events,
                "projection": {
                    "schema": "field.trace.v1",
                    "version": "1.0.0",
                    "data": {"file": trace_proj_rel},
                },
            },
        },
    }
    manifest["evaluation"]["aggregates"] = verify_claims_pii_masking_v1(manifest, material)
    manifest_bytes = canonical(manifest)
    m_sha = digest(manifest_bytes)

    target_dir = bundles_dir / m_sha
    target_dir.mkdir(parents=True, exist_ok=True)
    release_doc = {
        "schema": "field.recorded-release.v1",
        "manifest": {"path": "manifest.json", "bytes": len(manifest_bytes), "sha256": m_sha},
        "files": [
            {"path": f["path"], "bytes": f["bytes"], "sha256": f["sha256"]} for f in ordered_files
        ],
    }
    for rel, body in material.items():
        dst = target_dir / rel
        dst.parent.mkdir(parents=True, exist_ok=True)
        dst.write_bytes(body)
    (target_dir / "manifest.json").write_bytes(manifest_bytes)
    (target_dir / "release.json").write_bytes(canonical(release_doc))
    verify_bundle(target_dir / "manifest.json")

    latest_info = {
        "schema": run_schema,
        "recorded": recorded,
        "label": "Recorded model run" if recorded else "Sample data · not a model run",
        "manifest_sha256": m_sha,
        "manifest_path": f"{m_sha}/manifest.json",
        "release_path": f"{m_sha}/release.json",
        "presets_index_path": presets_rel,
        "report_path": report_rel,
    }
    if write_latest:
        latest_doc = {
            **latest_info,
            "manifest_path": f"bundles/{m_sha}/manifest.json",
            "release_path": f"bundles/{m_sha}/release.json",
        }
        (bundles_dir / "latest.json").write_text(
            json.dumps(latest_doc, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
    return latest_info
