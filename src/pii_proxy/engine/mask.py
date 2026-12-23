"""Deterministic overlap resolver, UTF-8 byte-keyed vault builder, and tokenizer (D2)."""

from __future__ import annotations

import hashlib
import unicodedata

from pii_proxy.engine.escape import escape_literals
from pii_proxy.engine.patterns import detect_candidates
from pii_proxy.engine.types import (
    CLASS_PRIORITY,
    ENTITY_CLASSES,
    CandidateSpan,
    MaskResult,
    VaultSpan,
)
from pii_proxy.engine.validators import normalize_ocr_digits


def _canonical_cluster_key(entity_class: str, surface_utf8: bytes) -> str:
    text = unicodedata.normalize("NFKC", surface_utf8.decode("utf-8", errors="replace"))
    if entity_class in ("SSN", "PHN", "BANK"):
        digits = "".join(ch for ch in normalize_ocr_digits(text) if ch.isdigit())
        if entity_class == "PHN" and len(digits) > 10 and digits.startswith("1"):
            digits = digits[1:11]
        return digits or text.casefold()
    if entity_class in ("CLM", "MED"):
        return "".join(ch for ch in normalize_ocr_digits(text.upper()) if ch.isalnum())
    if entity_class == "EMAIL":
        return text.replace(" ", "").casefold()
    return " ".join(text.casefold().split())


def resolve_overlaps(candidates: list[CandidateSpan]) -> list[CandidateSpan]:
    """Sort by (start_byte ASC, -byte_len ASC, class_priority ASC) and select non-overlapping."""
    ordered = sorted(
        candidates,
        key=lambda c: (
            c.start_byte,
            -(c.end_byte - c.start_byte),
            CLASS_PRIORITY[c.entity_class],
            c.rule_id,
        ),
    )
    accepted: list[CandidateSpan] = []
    last_end = 0
    for cand in ordered:
        if cand.start_byte >= last_end:
            accepted.append(cand)
            last_end = cand.end_byte
    return accepted


def mask_bytes(
    raw_bytes: bytes,
    *,
    disabled_classes: frozenset[str] = frozenset(),
    disabled_rule_ids: frozenset[str] = frozenset(),
) -> MaskResult:
    """Tokenize 9 PII classes over UTF-8 bytes with bijective literal-bracket escaping."""
    raw_bytes.decode("utf-8", errors="strict")
    candidates = detect_candidates(
        raw_bytes,
        disabled_classes=disabled_classes,
        disabled_rule_ids=disabled_rule_ids,
    )
    resolved = resolve_overlaps(candidates)

    vault: dict[str, bytes] = {}
    token_by_surface: dict[tuple[str, bytes], str] = {}
    token_classes: dict[str, str] = {}
    token_clusters: dict[str, str] = {}
    class_seq: dict[str, int] = dict.fromkeys(ENTITY_CLASSES, 0)
    cluster_seq: dict[str, int] = dict.fromkeys(ENTITY_CLASSES, 0)
    cluster_by_canon: dict[tuple[str, str], str] = {}
    spans_out: list[VaultSpan] = []

    out = bytearray()
    cursor = 0
    for cand in resolved:
        out.extend(escape_literals(raw_bytes[cursor : cand.start_byte]))
        surface = raw_bytes[cand.start_byte : cand.end_byte]
        surf_key = (cand.entity_class, surface)
        token = token_by_surface.get(surf_key)
        if token is None:
            class_seq[cand.entity_class] += 1
            token = f"[{cand.entity_class}_{class_seq[cand.entity_class]:02d}]"
            token_by_surface[surf_key] = token
            vault[token] = surface
            token_classes[token] = cand.entity_class

        canon = (cand.entity_class, _canonical_cluster_key(cand.entity_class, surface))
        cluster_id = cluster_by_canon.get(canon)
        if cluster_id is None:
            cluster_seq[cand.entity_class] += 1
            cluster_id = f"cluster_{cand.entity_class.lower()}_{cluster_seq[cand.entity_class]:02d}"
            cluster_by_canon[canon] = cluster_id
        token_clusters[token] = cluster_id

        spans_out.append(
            VaultSpan(
                token=token,
                entity_class=cand.entity_class,
                rule_id=cand.rule_id,
                start_byte=cand.start_byte,
                end_byte=cand.end_byte,
                surface_utf8=surface,
                entity_cluster=cluster_id,
            )
        )
        out.extend(token.encode("ascii"))
        cursor = cand.end_byte

    out.extend(escape_literals(raw_bytes[cursor:]))
    masked = bytes(out)
    counts = {cls: count for cls, count in class_seq.items() if count > 0}
    return MaskResult(
        raw_sha256=hashlib.sha256(raw_bytes).hexdigest(),
        masked_bytes=masked,
        masked_sha256=hashlib.sha256(masked).hexdigest(),
        spans=tuple(spans_out),
        vault=vault,
        token_classes=token_classes,
        token_clusters=token_clusters,
        class_counts=counts,
    )
