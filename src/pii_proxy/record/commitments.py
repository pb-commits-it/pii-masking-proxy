"""Pre-replay commitments for the planned 24-preset Qwen3-8B recording pass."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pii_proxy.corpus import BENCHMARK_METHOD_ID, evaluate_corpus_split, generate_corpus

SYSTEM_PROMPT = (
    "You are a claims-intake triage assistant for Weatherglass Mutual (Demo · fictional client). "
    "Input text has already been deterministically tokenized so sensitive spans appear as typed "
    "placeholders such as [CLM_01], [PER_01], [SSN_01], [DOB_01], [PHN_01], [EMAIL_01], [ADDR_01], "
    "[BANK_01], and [MED_01], while literal brackets appear escaped such as [\\SSN_01]. "
    "Write a concise two-paragraph structured adjuster triage note preserving exact [TYPE_NN] "
    "tokens where referenced and never inventing new [TYPE_NN] placeholders."
)


def _sha256_json(obj: Any) -> str:
    raw = json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    return hashlib.sha256(raw).hexdigest()


def build_pre_replay_commitments() -> dict[str, Any]:
    corpus = generate_corpus()
    bench = evaluate_corpus_split(corpus, split="held-out")
    method_spec: dict[str, Any] = {
        "scorer_method": BENCHMARK_METHOD_ID,
        "request_schema": "chat.request.v1",
        "profile": "llm.chat.v1",
        "presets_count": 24,
        "held_out_denominator": 400,
        "temperature": 0,
        "top_p": 1,
        "seed": 0,
        "max_tokens": 512,
        "system_prompt_sha256": hashlib.sha256(SYSTEM_PROMPT.encode("utf-8")).hexdigest(),
    }
    pilot_rule: dict[str, Any] = {
        "purpose": "smoke_and_24_preset_masked_recording",
        "smoke_preset_ids": ["P-04", "P-11", "P-19"],
        "full_preset_ids": [f"P-{i:02d}" for i in range(1, 25)],
        "mask_and_leak_gate_before_loopback_http": True,
        "local_host_guard_config": "host-guard.local.toml",
    }
    return {
        "schema": "claims.commitments.v1",
        "fictional_client": "Weatherglass Mutual",
        "synthetic": True,
        "hardware_target": "one 12 GB RTX 5070",
        "corpus": {
            "seed_name": corpus.manifest["seed_name"],
            "public_seed": corpus.manifest["public_seed"],
            "manifest_sha256": corpus.manifest["manifest_sha256"],
            "development_jsonl_sha256": corpus.manifest["digests"]["development_jsonl_sha256"],
            "held_out_jsonl_sha256": corpus.manifest["digests"]["held_out_jsonl_sha256"],
            "presets_jsonl_sha256": corpus.manifest["digests"]["presets_jsonl_sha256"],
        },
        "benchmark_held_out_core_sha256": bench["deterministic_core_sha256"],
        "method": method_spec,
        "method_sha256": _sha256_json(method_spec),
        "model": {
            "model_id": "Qwen3-8B",
            "family": "Qwen3",
            "variant": "Qwen3-8B",
            "hf_repository": "Qwen/Qwen3-8B",
            "published_size": "8.2B parameters",
            "license": "Apache-2.0",
            "quantization_format": "GGUF",
            "quantization_scheme": "Q4_K_M",
            "disable_thinking": True,
        },
        "pilot_rule": pilot_rule,
        "pilot_rule_sha256": _sha256_json(pilot_rule),
    }


def verify_commitments_file(path: Path) -> dict[str, Any]:
    if not path.is_file():
        raise ValueError(f"Missing pre-replay commitments file: {path}")
    actual = json.loads(path.read_text(encoding="utf-8"))
    expected = build_pre_replay_commitments()
    if actual != expected:
        raise ValueError("Pre-replay commitments mismatch current corpus/method digests")
    return expected
