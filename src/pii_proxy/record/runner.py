"""Loopback-only masked preset recorder and deterministic sample runner (D9)."""

from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import json
import sys
import time
import urllib.parse
import urllib.request
from dataclasses import replace
from pathlib import Path
from typing import Any

from fieldkit.host_guard import HostGuard, HostGuardConfig, load_host_guard_config

from pii_proxy.corpus import generate_corpus
from pii_proxy.engine import (
    leak_gate,
    mask_bytes,
    restore_outbound_with_count,
    verify_input_roundtrip,
)
from pii_proxy.record.commitments import SYSTEM_PROMPT, verify_commitments_file

_LOOPBACK_OPENER = urllib.request.build_opener(urllib.request.ProxyHandler({}))


class HostGuardPausedError(RuntimeError):
    """Raised when fieldkit.host_guard pauses or refuses loopback recording."""


def build_recording_guard(
    *,
    guard_config: Path | None = None,
    pause_file: Path | None = None,
    min_mem_mib: int | None = None,
    max_item_seconds: float = 120.0,
) -> HostGuard:
    cfg: HostGuardConfig = load_host_guard_config(guard_config)
    if pause_file is not None or min_mem_mib is not None:
        cfg = replace(
            cfg,
            enabled=True,
            disabled_reason=None,
            pause_signal_path=pause_file if pause_file is not None else cfg.pause_signal_path,
            min_mem_available_bytes=(
                min_mem_mib * 1024 * 1024
                if min_mem_mib is not None
                else cfg.min_mem_available_bytes
            ),
        )
    return HostGuard.from_config(cfg, pre_window_margin_seconds=max_item_seconds)


def _validate_loopback_endpoint(endpoint: str) -> str:
    parsed = urllib.parse.urlsplit(endpoint)
    if parsed.scheme != "http" or not parsed.hostname or parsed.username or parsed.password:
        raise ValueError("Recorder endpoint must be unauthenticated loopback http://...")
    host = parsed.hostname
    is_loop = host == "localhost"
    if not is_loop:
        try:
            is_loop = ipaddress.ip_address(host).is_loopback
        except ValueError:
            is_loop = False
    if not is_loop:
        raise ValueError(f"Refusing non-loopback recording endpoint host: {host!r}")
    return endpoint


def parse_sse_stream(sse_bytes: bytes) -> tuple[str, str | None, int | None, int | None]:
    parts: list[str] = []
    finish_reason: str | None = None
    prompt_tok: int | None = None
    comp_tok: int | None = None
    saw_done = False

    for raw_line in sse_bytes.split(b"\n"):
        line = raw_line.rstrip(b"\r").decode("utf-8", errors="strict").strip()
        if not line or line.startswith(":") or not line.startswith("data:"):
            continue
        payload = line[5:].strip()
        if not payload:
            continue
        if payload == "[DONE]":
            saw_done = True
            break
        chunk = json.loads(payload)
        usage = chunk.get("usage")
        if isinstance(usage, dict):
            if isinstance(usage.get("prompt_tokens"), int):
                prompt_tok = int(usage["prompt_tokens"])
            if isinstance(usage.get("completion_tokens"), int):
                comp_tok = int(usage["completion_tokens"])
        choices = chunk.get("choices")
        if isinstance(choices, list) and choices:
            c0 = choices[0]
            if isinstance(c0.get("finish_reason"), str):
                finish_reason = str(c0["finish_reason"])
            delta = c0.get("delta")
            if isinstance(delta, dict) and isinstance(delta.get("content"), str):
                parts.append(delta["content"])

    if not saw_done:
        raise ValueError("SSE response stream missing data: [DONE]")
    return "".join(parts), finish_reason, prompt_tok, comp_tok


def _build_chat_request_bytes(masked_text: str, *, model_id: str, disable_thinking: bool) -> bytes:
    doc: dict[str, Any] = {
        "model": model_id,
        "messages": [
            {"role": "system", "content": SYSTEM_PROMPT},
            {"role": "user", "content": masked_text},
        ],
        "temperature": 0,
        "top_p": 1,
        "seed": 0,
        "max_tokens": 512,
        "stream": True,
        "stream_options": {"include_usage": True},
    }
    if disable_thinking:
        doc["chat_template_kwargs"] = {"enable_thinking": False}
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def record_presets_loopback(
    *,
    endpoint: str,
    out_dir: Path,
    commitments_path: Path,
    guard_config: Path | None = None,
    pause_file: Path | None = None,
    min_mem_mib: int | None = None,
    engine_version: str = "llama-server-loopback",
    engine_build: str = "local-loopback",
) -> Path:
    """Mask + leak_gate all 24 presets BEFORE calling 127.0.0.1 /v1/chat/completions."""
    _validate_loopback_endpoint(endpoint)
    guard = build_recording_guard(
        guard_config=guard_config, pause_file=pause_file, min_mem_mib=min_mem_mib
    )
    if not guard.config.enabled:
        print(f"note: {guard.status_message()}", file=sys.stderr)
    reason0 = guard.check_boundary()
    if reason0 is not None:
        raise HostGuardPausedError(f"Host guard paused recording before start: {reason0}")
    commitments = verify_commitments_file(commitments_path)
    corpus = generate_corpus()
    model_cfg = commitments["model"]

    out_dir.mkdir(parents=True, exist_ok=True)
    bodies_dir = out_dir / "bodies"
    bodies_dir.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    t_wall_start = time.monotonic_ns()

    for order, preset in enumerate(corpus.presets):
        reason = guard.check_boundary()
        if reason is not None:
            raise HostGuardPausedError(f"Host guard paused recording at {preset.doc_id}: {reason}")
        # Mandatory zero-PII boundary: mask & leak_gate BEFORE building wire request
        masked = mask_bytes(preset.raw_bytes)
        leak_gate(masked.masked_bytes, masked.vault)
        masked_str = masked.masked_bytes.decode("utf-8")
        req_bytes = _build_chat_request_bytes(
            masked_str,
            model_id=str(model_cfg["model_id"]),
            disable_thinking=bool(model_cfg["disable_thinking"]),
        )
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        (bodies_dir / f"{req_sha}.json").write_bytes(req_bytes)

        http_req = urllib.request.Request(
            endpoint,
            data=req_bytes,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        t_rec_ns = time.time_ns()
        t_mono0 = time.monotonic_ns()
        first_chunk_ns: int | None = None
        sse_buf = bytearray()
        with _LOOPBACK_OPENER.open(http_req, timeout=120) as resp:
            for line in resp:
                if first_chunk_ns is None and line.strip():
                    first_chunk_ns = time.monotonic_ns()
                sse_buf.extend(line)
        t_mono1 = time.monotonic_ns()
        t_del_ns = t_rec_ns + max(1, t_mono1 - t_mono0)
        sse_bytes = bytes(sse_buf)
        sse_sha = hashlib.sha256(sse_bytes).hexdigest()
        (bodies_dir / f"{sse_sha}.sse").write_bytes(sse_bytes)

        reply_masked, finish_reason, p_tok, c_tok = parse_sse_stream(sse_bytes)
        restored_bytes, resolved_n = restore_outbound_with_count(
            reply_masked.encode("utf-8"), masked.vault
        )
        if not verify_input_roundtrip(preset.raw_bytes, masked.masked_bytes, masked.vault):
            raise RuntimeError(f"Input roundtrip failed on {preset.doc_id}")

        total_ms = round((t_mono1 - t_mono0) / 1_000_000.0, 3)
        ttft_ms = (
            round((first_chunk_ns - t_mono0) / 1_000_000.0, 3)
            if first_chunk_ns is not None
            else total_ms
        )
        decode_ms = round(max(0.0, total_ms - ttft_ms), 3)
        records.append(
            {
                "order": order,
                "preset_id": preset.doc_id,
                "stratum": preset.stratum,
                "title": preset.title,
                "raw_sha256": masked.raw_sha256,
                "masked_text": masked_str,
                "masked_sha256": masked.masked_sha256,
                "class_counts": masked.class_counts,
                "request_sha256": req_sha,
                "response_sse_sha256": sse_sha,
                "assistant_masked_text": reply_masked,
                "restored_sha256": hashlib.sha256(restored_bytes).hexdigest(),
                "resolved_tokens": resolved_n,
                "finish_reason": finish_reason or "stop",
                "prompt_tokens": p_tok or 0,
                "completion_tokens": c_tok or 0,
                "received_ns": str(t_rec_ns),
                "delivered_ns": str(t_del_ns),
                "ttft_ms": ttft_ms,
                "decode_ms": decode_ms,
                "total_ms": total_ms,
            }
        )

    wall_s = round((time.monotonic_ns() - t_wall_start) / 1_000_000_000.0, 4)
    raw_meta = {
        "schema": "claims.raw-run.v1",
        "recorded": True,
        "recorded_at": dt.datetime.now(dt.UTC).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "commitments": commitments,
        "engine": {"name": "llama.cpp", "version": engine_version, "build": engine_build},
        "wall_seconds": wall_s,
        "records": records,
    }
    raw_path = out_dir / "raw_run.json"
    raw_path.write_text(json.dumps(raw_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return raw_path


def record_scripted_sample_run(*, out_dir: Path, commitments_path: Path) -> Path:
    """Emit deterministic 24-preset sample run (recorded=False, zero fabricated GPU timings)."""
    commitments = verify_commitments_file(commitments_path)
    corpus = generate_corpus()
    out_dir.mkdir(parents=True, exist_ok=True)
    bodies_dir = out_dir / "bodies"
    bodies_dir.mkdir(parents=True, exist_ok=True)

    records: list[dict[str, Any]] = []
    for order, preset in enumerate(corpus.presets):
        masked = mask_bytes(preset.raw_bytes)
        leak_gate(masked.masked_bytes, masked.vault)
        masked_str = masked.masked_bytes.decode("utf-8")
        req_bytes = _build_chat_request_bytes(
            masked_str, model_id="sample-claims-draft-v1", disable_thinking=True
        )
        req_sha = hashlib.sha256(req_bytes).hexdigest()
        (bodies_dir / f"{req_sha}.json").write_bytes(req_bytes)

        reply_masked = preset.sample_draft_template or "Triage ([CLM_01]): reviewed."
        chunk = {
            "id": f"sample-{preset.doc_id}",
            "object": "chat.completion.chunk",
            "choices": [{"index": 0, "delta": {"content": reply_masked}, "finish_reason": "stop"}],
            "usage": None,
        }
        sse_bytes = (
            b"data: "
            + json.dumps(chunk, sort_keys=True, separators=(",", ":")).encode("utf-8")
            + b"\n\ndata: [DONE]\n"
        )
        sse_sha = hashlib.sha256(sse_bytes).hexdigest()
        (bodies_dir / f"{sse_sha}.sse").write_bytes(sse_bytes)

        restored_bytes, resolved_n = restore_outbound_with_count(
            reply_masked.encode("utf-8"), masked.vault
        )
        if not verify_input_roundtrip(preset.raw_bytes, masked.masked_bytes, masked.vault):
            raise RuntimeError(f"Sample roundtrip failed on {preset.doc_id}")

        records.append(
            {
                "order": order,
                "preset_id": preset.doc_id,
                "stratum": preset.stratum,
                "title": preset.title,
                "raw_sha256": masked.raw_sha256,
                "masked_text": masked_str,
                "masked_sha256": masked.masked_sha256,
                "class_counts": masked.class_counts,
                "request_sha256": req_sha,
                "response_sse_sha256": sse_sha,
                "assistant_masked_text": reply_masked,
                "restored_sha256": hashlib.sha256(restored_bytes).hexdigest(),
                "resolved_tokens": resolved_n,
                "finish_reason": "stop",
                "prompt_tokens": None,
                "completion_tokens": None,
                "received_ns": None,
                "delivered_ns": None,
                "ttft_ms": None,
                "decode_ms": None,
                "total_ms": None,
            }
        )

    raw_meta = {
        "schema": "claims.raw-run.v1",
        "recorded": False,
        "recorded_at": None,
        "commitments": commitments,
        "engine": {
            "name": "deterministic-sample-fixture",
            "version": "0.1.0",
            "build": "claims-pii-v1-sample",
        },
        "wall_seconds": None,
        "records": records,
    }
    raw_path = out_dir / "raw_run.json"
    raw_path.write_text(json.dumps(raw_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return raw_path
