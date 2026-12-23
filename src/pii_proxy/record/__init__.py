"""Public API for pii_proxy.record."""

from __future__ import annotations

from pii_proxy.record.commitments import (
    SYSTEM_PROMPT,
    build_pre_replay_commitments,
    verify_commitments_file,
)
from pii_proxy.record.export import export_bundle
from pii_proxy.record.runner import (
    HostGuardPausedError,
    build_recording_guard,
    parse_sse_stream,
    record_presets_loopback,
    record_scripted_sample_run,
)
from pii_proxy.record.verify_plugin import verify_bundle, verify_claims_pii_masking_v1

__all__ = [
    "SYSTEM_PROMPT",
    "HostGuardPausedError",
    "build_pre_replay_commitments",
    "build_recording_guard",
    "export_bundle",
    "parse_sse_stream",
    "record_presets_loopback",
    "record_scripted_sample_run",
    "verify_bundle",
    "verify_claims_pii_masking_v1",
    "verify_commitments_file",
]
