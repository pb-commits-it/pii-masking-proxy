"""Data structures, strata census, and exact UTF-8 byte-span builder for claims-pii-v1."""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any

PUBLIC_SEED_NAME = "claims-pii-v1"
PUBLIC_SEED_INT = 20260601
CORPUS_SCHEMA = "claims.pii-corpus.v1"

STRATA_SPEC: tuple[dict[str, Any], ...] = (
    {
        "key": "fnol_clean",
        "label": "Structured FNOL intake",
        "hard_case": "Multi-field auto & property loss notices; DOB vs. date-of-loss separation",
        "held_out": 80,
        "dev": 20,
        "presets": 4,
    },
    {
        "key": "coref_multiparty",
        "label": "Repeated coreference & multi-party",
        "hard_case": (
            "Insured, claimant, witness, and physician in one note; "
            "repeated exact spans share one token"
        ),
        "held_out": 75,
        "dev": 20,
        "presets": 4,
    },
    {
        "key": "ocr_splits",
        "label": "OCR noise & line-wrap splits",
        "hard_case": "1/l/I and 0/O substitutions, hyphen/newline-split SSNs, spaced emails",
        "held_out": 70,
        "dev": 18,
        "presets": 4,
    },
    {
        "key": "overlapping_spans",
        "label": "Overlapping & nested spans",
        "hard_case": "Person surname inside street or email; phone digits adjacent to claim ref",
        "held_out": 65,
        "dev": 16,
        "presets": 4,
    },
    {
        "key": "ach_medical",
        "label": "Medical & ACH attachments",
        "hard_case": (
            "Bodily-injury clinic notes with MRN/NPI + ABA routing and settlement account lines"
        ),
        "held_out": 60,
        "dev": 14,
        "presets": 4,
    },
    {
        "key": "bracket_unicode",
        "label": "Literal brackets & Unicode",
        "hard_case": (
            "Pre-existing [SSN_01] literals escaped to [\\SSN_01]; NFC/NFKC diacritics in names"
        ),
        "held_out": 50,
        "dev": 12,
        "presets": 4,
    },
)


@dataclass(frozen=True, slots=True)
class GoldSpan:
    entity_class: str
    start_byte: int
    end_byte: int
    surface_utf8: bytes
    pool_key: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "entity_class": self.entity_class,
            "start_byte": self.start_byte,
            "end_byte": self.end_byte,
            "surface": self.surface_utf8.decode("utf-8"),
            "pool_key": self.pool_key,
        }


@dataclass(frozen=True, slots=True)
class CorpusDocument:
    doc_id: str
    split: str
    stratum: str
    stratum_label: str
    title: str
    template_family: str
    raw_bytes: bytes
    raw_sha256: str
    gold_spans: tuple[GoldSpan, ...]
    sample_draft_template: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "doc_id": self.doc_id,
            "split": self.split,
            "stratum": self.stratum,
            "stratum_label": self.stratum_label,
            "title": self.title,
            "template_family": self.template_family,
            "raw_text": self.raw_bytes.decode("utf-8"),
            "raw_sha256": self.raw_sha256,
            "gold_spans": [span.to_dict() for span in self.gold_spans],
            "synthetic": True,
        }


@dataclass(frozen=True, slots=True)
class GeneratedCorpus:
    development: tuple[CorpusDocument, ...]
    held_out: tuple[CorpusDocument, ...]
    presets: tuple[CorpusDocument, ...]
    manifest: dict[str, Any]


class RenderBuilder:
    """Assemble UTF-8 document bytes while recording exact GoldSpan byte offsets."""

    def __init__(self) -> None:
        self._buf = bytearray()
        self._spans: list[GoldSpan] = []

    def text(self, s: str | bytes) -> RenderBuilder:
        raw = s.encode("utf-8") if isinstance(s, str) else s
        self._buf.extend(raw)
        return self

    def span(
        self, entity_class: str, s: str | bytes, *, pool_key: str | None = None
    ) -> RenderBuilder:
        raw = s.encode("utf-8") if isinstance(s, str) else s
        start = len(self._buf)
        self._buf.extend(raw)
        end = len(self._buf)
        key = pool_key if pool_key is not None else raw.decode("utf-8")
        self._spans.append(GoldSpan(entity_class, start, end, raw, key))
        return self

    def build(
        self,
        *,
        doc_id: str,
        split: str,
        stratum: str,
        stratum_label: str,
        title: str,
        template_family: str,
        sample_draft_template: str | None = None,
    ) -> CorpusDocument:
        raw = bytes(self._buf)
        return CorpusDocument(
            doc_id=doc_id,
            split=split,
            stratum=stratum,
            stratum_label=stratum_label,
            title=title,
            template_family=template_family,
            raw_bytes=raw,
            raw_sha256=hashlib.sha256(raw).hexdigest(),
            gold_spans=tuple(self._spans),
            sample_draft_template=sample_draft_template,
        )
