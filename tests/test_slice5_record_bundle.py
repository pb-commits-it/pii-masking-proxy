"""Slice 5 pre-replay commitments, loopback recorder, bundle exporter, and canary/tamper tests."""

from __future__ import annotations

import hashlib
import json
import threading
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest
from fieldkit.common import InvalidArtifact
from fieldkit.recorded import verify as fieldkit_verify

from pii_proxy.cli import main
from pii_proxy.corpus import generate_corpus
from pii_proxy.record import (
    build_pre_replay_commitments,
    export_bundle,
    record_presets_loopback,
    record_scripted_sample_run,
    verify_bundle,
)

ROOT = Path(__file__).resolve().parent.parent


def test_pre_replay_commitments_and_committed_sample_bundle() -> None:
    commitments = build_pre_replay_commitments()
    committed_path = ROOT / "commitments/pre-replay.json"
    assert committed_path.is_file()
    assert json.loads(committed_path.read_text(encoding="utf-8")) == commitments
    assert commitments["hardware_target"] == "one 12 GB RTX 5070"

    latest = json.loads((ROOT / "bundles/latest.json").read_text(encoding="utf-8"))
    assert latest["recorded"] is False
    assert latest["schema"] == "field.example-run.v1"
    assert latest["label"] == "Sample data · not a model run"

    manifest_path = ROOT / latest["manifest_path"]
    verified_fk = fieldkit_verify(manifest_path)
    assert verified_fk.manifest_sha256 == latest["manifest_sha256"]
    verified_px = verify_bundle(manifest_path)
    assert verified_px["zero_canary_bodies"] is True
    assert verified_px["presets_verified"] == 24
    assert verified_px["recorded"] is False

    assert main(["commitments", "--check"]) == 0
    assert main(["verify-bundle", str(manifest_path)]) == 0


def test_loopback_recorder_masks_before_wire_and_exports_recorded_bundle(tmp_path: Path) -> None:
    observed_wire_bodies: list[bytes] = []

    class _MockLlamaHandler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            raw = self.rfile.read(length)
            observed_wire_bodies.append(raw)
            req_doc = json.loads(raw.decode("utf-8"))
            user_msg = req_doc["messages"][-1]["content"]
            tok = "[CLM_01]" if "[CLM_01]" in user_msg else "none"
            reply = f"Triage ({tok}): verified masked loopback response."
            chunk = {
                "id": "chatcmpl-mock",
                "object": "chat.completion.chunk",
                "choices": [{"index": 0, "delta": {"content": reply}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 120, "completion_tokens": 14, "total_tokens": 134},
            }
            sse = f"data: {json.dumps(chunk)}\n\ndata: [DONE]\n".encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/event-stream")
            self.end_headers()
            self.wfile.write(sse)

        def log_message(self, format: str, *args: Any) -> None:
            _ = (format, args)

    # Non-loopback endpoint must be refused before any network I/O
    with pytest.raises(ValueError, match="loopback"):
        record_presets_loopback(
            endpoint="http://198.51.100.10:8080/v1/chat/completions",
            out_dir=tmp_path / "bad",
            commitments_path=ROOT / "commitments/pre-replay.json",
        )

    server = HTTPServer(("127.0.0.1", 0), _MockLlamaHandler)
    port = server.server_port
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        raw_dir = tmp_path / "raw_rec"
        record_presets_loopback(
            endpoint=f"http://127.0.0.1:{port}/v1/chat/completions",
            out_dir=raw_dir,
            commitments_path=ROOT / "commitments/pre-replay.json",
        )
        assert len(observed_wire_bodies) == 24
        corpus = generate_corpus()
        for preset in corpus.presets:
            for span in preset.gold_spans:
                for wire in observed_wire_bodies:
                    assert span.surface_utf8 not in wire

        out_bundles = tmp_path / "bundles_rec"
        exported = export_bundle(raw_dir=raw_dir, bundles_dir=out_bundles)
        assert exported["recorded"] is True
        assert exported["schema"] == "field.recorded-run.v1"
        m_path = out_bundles / exported["manifest_path"]
        fieldkit_verify(m_path)
        ver = verify_bundle(m_path)
        assert ver["recorded"] is True
        assert ver["zero_canary_bodies"] is True
    finally:
        server.shutdown()
        server.server_close()


def test_bundle_tamper_and_canary_injection_rejected(tmp_path: Path) -> None:
    raw_sample = tmp_path / "raw_sample"
    record_scripted_sample_run(
        out_dir=raw_sample, commitments_path=ROOT / "commitments/pre-replay.json"
    )
    b_dir = tmp_path / "bundles"
    exported = export_bundle(raw_dir=raw_sample, bundles_dir=b_dir)
    m_path = b_dir / exported["manifest_path"]

    # Tamper 1: mutate bytes without updating digests -> payload integrity mismatch
    bundle_root = m_path.parent
    manifest = json.loads(m_path.read_text(encoding="utf-8"))
    req_rel = manifest["payload"]["input"]["requests"][3]["received"]["file"]
    req_file = bundle_root / req_rel
    orig_bytes = req_file.read_bytes()
    req_doc = json.loads(orig_bytes.decode("utf-8"))
    req_doc["messages"][-1]["content"] += " leaked Elena V. Marlowe"
    tampered_bytes = json.dumps(req_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    req_file.write_bytes(tampered_bytes)
    with pytest.raises(InvalidArtifact):
        fieldkit_verify(m_path)

    # Tamper 2: even if content-addressed filename, manifest, and release hashes are all recomputed,
    # verify_claims_pii_masking_v1 rejects the leaked canary in bodies/!
    req_file.unlink()
    new_sha = hashlib.sha256(tampered_bytes).hexdigest()
    new_rel = f"bodies/{new_sha}.json"
    (bundle_root / new_rel).write_bytes(tampered_bytes)
    manifest["payload"]["input"]["requests"][3]["received"] = {"file": new_rel}
    manifest["payload"]["input"]["requests"][3]["forwarded"] = {"file": new_rel}
    for ev in manifest["payload"]["trace"]["events"]:
        if ev["source"]["file"] == req_rel:
            ev["source"] = {"file": new_rel}
    trace_rel = manifest["payload"]["trace"]["projection"]["data"]["file"]
    trace_bytes = json.dumps(
        {"schema": "field.trace.v1", "events": manifest["payload"]["trace"]["events"]},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    (bundle_root / trace_rel).unlink()
    new_trace_sha = hashlib.sha256(trace_bytes).hexdigest()
    new_trace_rel = f"traces/{new_trace_sha}.json"
    (bundle_root / new_trace_rel).write_bytes(trace_bytes)
    manifest["payload"]["trace"]["projection"]["data"] = {"file": new_trace_rel}
    new_files = []
    for f_entry in manifest["files"]:
        if f_entry["path"] == req_rel:
            new_files.append(
                {
                    **f_entry,
                    "path": new_rel,
                    "bytes": len(tampered_bytes),
                    "sha256": new_sha,
                    "source_sha256": new_sha,
                }
            )
        elif f_entry["path"] == trace_rel:
            new_files.append(
                {
                    **f_entry,
                    "path": new_trace_rel,
                    "bytes": len(trace_bytes),
                    "sha256": new_trace_sha,
                    "source_sha256": new_trace_sha,
                    "references": sorted(
                        {ev["source"]["file"] for ev in manifest["payload"]["trace"]["events"]}
                    ),
                }
            )
        else:
            new_files.append(f_entry)
    manifest["files"] = sorted(new_files, key=lambda x: x["path"])
    m_bytes = json.dumps(manifest, sort_keys=True, separators=(",", ":")).encode("utf-8")
    m_path.write_bytes(m_bytes)
    rel_doc = {
        "schema": "field.recorded-release.v1",
        "manifest": {
            "path": "manifest.json",
            "bytes": len(m_bytes),
            "sha256": hashlib.sha256(m_bytes).hexdigest(),
        },
        "files": [
            {"path": f["path"], "bytes": f["bytes"], "sha256": f["sha256"]}
            for f in manifest["files"]
        ],
    }
    (bundle_root / "release.json").write_bytes(
        json.dumps(rel_doc, sort_keys=True, separators=(",", ":")).encode("utf-8")
    )
    with pytest.raises(InvalidArtifact, match="canary"):
        fieldkit_verify(m_path)
