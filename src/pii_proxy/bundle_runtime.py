"""Runtime bundle lookup and safe static-asset serving helper for walkthrough mode."""

from __future__ import annotations

import json
import mimetypes
from dataclasses import dataclass
from pathlib import Path

from pii_proxy.corpus.presets_data import build_presets
from pii_proxy.corpus.types import CorpusDocument


@dataclass(frozen=True, slots=True)
class LoadedBundle:
    bundle_sha256: str
    schema: str
    recorded: bool
    label: str
    responses_by_preset: dict[str, tuple[str, str]]


def load_bundle_index(bundles_dir: Path | None) -> tuple[dict[str, CorpusDocument], LoadedBundle]:
    presets = {doc.doc_id: doc for doc in build_presets()}
    if bundles_dir is not None:
        latest_path = bundles_dir / "latest.json"
        if latest_path.is_file():
            latest = json.loads(latest_path.read_text(encoding="utf-8"))
            b_sha = str(latest["manifest_sha256"])
            m_path = bundles_dir / b_sha / "manifest.json"
            if m_path.is_file():
                manifest = json.loads(m_path.read_text(encoding="utf-8"))
                recorded = bool(manifest["labels"]["recorded"])
                idx_rel = str(latest.get("presets_index_path", ""))
                resp_map: dict[str, tuple[str, str]] = {}
                if idx_rel and (bundles_dir / b_sha / idx_rel).is_file():
                    idx_doc = json.loads(
                        (bundles_dir / b_sha / idx_rel).read_text(encoding="utf-8")
                    )
                    for item in idx_doc.get("presets", []):
                        resp_map[str(item["preset_id"])] = (
                            str(item["masked_sha256"]),
                            str(item["assistant_masked_text"]),
                        )
                return presets, LoadedBundle(
                    bundle_sha256=b_sha,
                    schema=str(manifest["schema"]),
                    recorded=recorded,
                    label=("Recorded model run" if recorded else "Sample data · not a model run"),
                    responses_by_preset=resp_map,
                )

    fallback_map = {pid: ("", doc.sample_draft_template or "") for pid, doc in presets.items()}
    return presets, LoadedBundle(
        bundle_sha256="sample-pre-bundle",
        schema="field.example-run.v1",
        recorded=False,
        label="Sample data · not a model run",
        responses_by_preset=fallback_map,
    )


def resolve_safe_web_file(web_dir: Path, rel_path: str) -> tuple[bytes, str] | None:
    if "\x00" in rel_path:
        return None
    try:
        root = web_dir.resolve()
        clean = rel_path.strip("/")
        if not clean:
            clean = "overview.html"
        raw_candidate = root / clean
        candidate = raw_candidate.resolve()
        if not candidate.is_relative_to(root) or not candidate.is_file():
            return None
        data = candidate.read_bytes()
    except (ValueError, OSError):
        return None
    mime, _ = mimetypes.guess_type(candidate.name)
    if candidate.suffix == ".sse":
        mime = "text/event-stream"
    elif candidate.suffix == ".woff2":
        mime = "font/woff2"
    return data, mime or "application/octet-stream"
