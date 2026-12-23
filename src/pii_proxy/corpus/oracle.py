"""Independent reference span-boundary, checksum, and split-disjointness oracle (ADR 004)."""

from __future__ import annotations

import re
from collections import Counter
from typing import Any

from pii_proxy.corpus.types import STRATA_SPEC, CorpusDocument, GeneratedCorpus
from pii_proxy.engine.span_validators import (
    claim_id_valid,
    email_valid,
    nanp_phone_valid,
    person_name_valid,
)
from pii_proxy.engine.types import ENTITY_CLASSES
from pii_proxy.engine.validators import (
    aba_routing_valid,
    dob_context_valid,
    normalize_ocr_digits,
    npi_luhn_valid,
    ssa_ssn_valid,
    usps_state_zip_valid,
)

_STATE_ZIP_TAIL_RE = re.compile(r",\s+([A-Z]{2})\s+([0-9]{5}(?:-[0-9]{4})?)$")
_ABA_EXTRACT_RE = re.compile(r"\bABA\s+([0-9]{9})\b")
_NPI_EXTRACT_RE = re.compile(r"\bNPI\s+([12][0-9]{9})\b")


def _fail(msg: str) -> None:
    raise ValueError(f"oracle validation failed: {msg}")


def _validate_single_document(doc: CorpusDocument) -> None:
    try:
        doc.raw_bytes.decode("utf-8", errors="strict")
    except UnicodeDecodeError as exc:
        _fail(f"{doc.doc_id}: invalid UTF-8 ({exc})")

    if not doc.gold_spans:
        _fail(f"{doc.doc_id}: empty gold_spans")

    prev_end = 0
    for span in doc.gold_spans:
        if span.entity_class not in ENTITY_CLASSES:
            _fail(f"{doc.doc_id}: unknown entity_class {span.entity_class!r}")
        if (
            span.start_byte < prev_end
            or span.start_byte >= span.end_byte
            or span.end_byte > len(doc.raw_bytes)
        ):
            _fail(
                f"{doc.doc_id}: overlapping or out-of-bounds span "
                f"[{span.start_byte}, {span.end_byte})"
            )
        sliced = doc.raw_bytes[span.start_byte : span.end_byte]
        if sliced != span.surface_utf8:
            _fail(f"{doc.doc_id}: byte slice mismatch at [{span.start_byte}, {span.end_byte})")
        surf = sliced.decode("utf-8")
        prev_end = span.end_byte

        cls = span.entity_class
        if cls == "PER" and not person_name_valid(surf):
            _fail(f"{doc.doc_id}: invalid PER surface {surf!r}")
        elif cls == "EMAIL" and not email_valid(surf):
            _fail(f"{doc.doc_id}: invalid EMAIL surface {surf!r}")
        elif cls == "CLM" and not claim_id_valid(surf):
            _fail(f"{doc.doc_id}: invalid CLM surface {surf!r}")
        elif cls == "PHN" and not nanp_phone_valid(doc.raw_bytes, span.start_byte, span.end_byte):
            _fail(f"{doc.doc_id}: invalid PHN surface {surf!r}")
        elif cls == "DOB" and not dob_context_valid(doc.raw_bytes, span.start_byte, span.end_byte):
            _fail(f"{doc.doc_id}: DOB span lacks birth cue or hits loss-date cue {surf!r}")
        elif cls == "ADDR":
            m_addr = _STATE_ZIP_TAIL_RE.search(surf)
            if m_addr is None or not usps_state_zip_valid(m_addr.group(1), m_addr.group(2)):
                _fail(f"{doc.doc_id}: invalid USPS state/ZIP in ADDR {surf!r}")
        elif cls == "BANK":
            m_aba = _ABA_EXTRACT_RE.search(surf)
            if m_aba is None or not aba_routing_valid(m_aba.group(1)):
                _fail(f"{doc.doc_id}: invalid ABA mod-10 routing in BANK {surf!r}")
        elif cls == "MED" and surf.startswith("NPI "):
            m_npi = _NPI_EXTRACT_RE.search(surf)
            if m_npi is None or not npi_luhn_valid(m_npi.group(1)):
                _fail(f"{doc.doc_id}: invalid Luhn NPI in MED {surf!r}")
        elif cls == "SSN":
            norm_digits = "".join(ch for ch in normalize_ocr_digits(surf) if ch.isdigit())
            if len(norm_digits) != 9 or not ssa_ssn_valid(
                norm_digits[:3], norm_digits[3:5], norm_digits[5:], separated=True, cued=True
            ):
                _fail(f"{doc.doc_id}: invalid SSA SSN {surf!r}")


def validate_corpus_with_oracle(corpus: GeneratedCorpus) -> dict[str, Any]:
    """Independently check span offsets, checksums, strata counts, and 3-way split isolation."""
    splits: dict[str, tuple[CorpusDocument, ...]] = {
        "development": corpus.development,
        "held-out": corpus.held_out,
        "presets": corpus.presets,
    }
    if len(corpus.development) != 100 or len(corpus.held_out) != 400 or len(corpus.presets) != 24:
        _fail("unexpected split document counts")

    expected_strata = {
        "development": {str(s["key"]): int(s["dev"]) for s in STRATA_SPEC},
        "held-out": {str(s["key"]): int(s["held_out"]) for s in STRATA_SPEC},
        "presets": {str(s["key"]): int(s["presets"]) for s in STRATA_SPEC},
    }

    families_by_split: dict[str, set[str]] = {}
    pools_by_split: dict[str, dict[str, set[str]]] = {}
    total_spans = 0

    for split_name, docs in splits.items():
        counts = Counter(d.stratum for d in docs)
        if dict(counts) != expected_strata[split_name]:
            _fail(f"{split_name}: stratum counts {dict(counts)} != {expected_strata[split_name]}")
        fam_set: set[str] = set()
        cls_pools: dict[str, set[str]] = {c: set() for c in ENTITY_CLASSES}
        for doc in docs:
            _validate_single_document(doc)
            fam_set.add(doc.template_family)
            for span in doc.gold_spans:
                cls_pools[span.entity_class].add(span.pool_key)
                total_spans += 1
        families_by_split[split_name] = fam_set
        pools_by_split[split_name] = cls_pools

    split_names = ("development", "held-out", "presets")
    for i, s_a in enumerate(split_names):
        for s_b in split_names[i + 1 :]:
            fam_overlap = families_by_split[s_a] & families_by_split[s_b]
            if fam_overlap:
                _fail(f"template_family overlap between {s_a} and {s_b}: {sorted(fam_overlap)[:3]}")
            for cls in ENTITY_CLASSES:
                id_overlap = pools_by_split[s_a][cls] & pools_by_split[s_b][cls]
                if id_overlap:
                    _fail(f"{cls} pool overlap between {s_a} and {s_b} ({len(id_overlap)} items)")

    return {
        "schema": "claims.pii-oracle-receipt.v1",
        "valid": True,
        "checked_documents": sum(len(v) for v in splits.values()),
        "checked_gold_spans": total_spans,
        "split_disjoint": True,
        "template_families_disjoint": True,
        "manifest_sha256": corpus.manifest["manifest_sha256"],
    }
