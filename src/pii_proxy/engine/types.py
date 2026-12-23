"""Core data structures, constants, and bounded google-re2 compiler for pii_proxy.engine."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any

import re2

ENTITY_CLASSES: tuple[str, ...] = (
    "PER",
    "SSN",
    "CLM",
    "DOB",
    "PHN",
    "EMAIL",
    "ADDR",
    "BANK",
    "MED",
)

CLASS_PRIORITY: dict[str, int] = {
    "ADDR": 0,
    "EMAIL": 1,
    "BANK": 2,
    "SSN": 3,
    "CLM": 4,
    "MED": 5,
    "PHN": 6,
    "DOB": 7,
    "PER": 8,
}

RE2_MAX_MEM_BYTES = 8 * 1024 * 1024


def compile_re2(pattern: str | bytes, *, case_sensitive: bool = True) -> Any:
    """Compile a linear-time UTF-8 google-re2 automaton with bounded max_mem."""
    opts = re2.Options()
    opts.max_mem = RE2_MAX_MEM_BYTES
    opts.log_errors = False
    opts.case_sensitive = case_sensitive
    raw_pat = pattern.encode("utf-8") if isinstance(pattern, str) else pattern
    return re2.compile(raw_pat, opts)


@dataclass(frozen=True, slots=True)
class CandidateSpan:
    entity_class: str
    rule_id: str
    start_byte: int
    end_byte: int


@dataclass(frozen=True, slots=True)
class VaultSpan:
    token: str
    entity_class: str
    rule_id: str
    start_byte: int
    end_byte: int
    surface_utf8: bytes
    entity_cluster: str


@dataclass(frozen=True, slots=True)
class MaskResult:
    raw_sha256: str
    masked_bytes: bytes
    masked_sha256: str
    spans: tuple[VaultSpan, ...]
    vault: dict[str, bytes]
    token_classes: dict[str, str]
    token_clusters: dict[str, str]
    class_counts: dict[str, int]


@dataclass(frozen=True, slots=True)
class LeakGateVerdict:
    passed: bool
    vault_canaries_checked: int
    digit_substrings_checked: int
    residual_rules_checked: int


class LeakGateBlocked(Exception):
    """Raised when leak_gate detects a residual identifier before the model boundary."""

    http_status = 422
    error_code = "outbound_leak_blocked"

    def __init__(
        self,
        *,
        triggered_gate: str,
        entity_class: str,
        residual_rule_id: str,
        masked_byte_offset: tuple[int, int],
    ) -> None:
        super().__init__(
            f"{self.error_code}: gate={triggered_gate} class={entity_class} rule={residual_rule_id}"
        )
        self.triggered_gate = triggered_gate
        self.entity_class = entity_class
        self.residual_rule_id = residual_rule_id
        self.masked_byte_offset = masked_byte_offset

    def to_receipt_dict(
        self,
        *,
        seq: int,
        preset_id: str | None,
        prev_hash: str,
        entry_hash: str,
    ) -> dict[str, object]:
        return {
            "schema": "pii_proxy.leak_receipt.v1",
            "seq": seq,
            "status": "blocked_fail_closed",
            "http_status": self.http_status,
            "error_code": self.error_code,
            "preset_id": preset_id,
            "triggered_gate": self.triggered_gate,
            "entity_class": self.entity_class,
            "residual_rule_id": self.residual_rule_id,
            "masked_byte_offset": [self.masked_byte_offset[0], self.masked_byte_offset[1]],
            "bytes_crossed_model_boundary": 0,
            "raw_identifier_logged": False,
            "prev_hash": prev_hash,
            "entry_hash": entry_hash,
        }


class RestorationError(Exception):
    """Raised when outbound placeholder restoration encounters an unknown or truncated token."""

    http_status = 422
    error_code = "restoration_token_invalid"

    def __init__(self, reason: str, *, byte_offset: int) -> None:
        super().__init__(f"{self.error_code}: {reason} at byte {byte_offset}")
        self.reason = reason
        self.byte_offset = byte_offset
