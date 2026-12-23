"""Self-contained corpus span-boundary, checksum, and split-disjointness checker (ADR 007).

Uses zero validator imports from `pii_proxy.engine` so corpus structural checks do not
delegate back into the primary recognizer.
"""

from __future__ import annotations

import re
import unicodedata
from collections import Counter
from typing import Any

from pii_proxy.corpus.types import STRATA_SPEC, CorpusDocument, GeneratedCorpus
from pii_proxy.engine.types import ENTITY_CLASSES

_OCR_MAP = str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1"})
_ITIN_G = frozenset({*range(50, 66), *range(70, 89), *range(90, 93), *range(94, 100)})
_STATE_ZIP_TAIL_RE = re.compile(r",\s+([A-Z]{2})\s+([0-9]{5}(?:-[0-9]{4})?)$")
_ABA_EXTRACT_RE = re.compile(r"\bABA\s+([0-9]{9})\b")
_NPI_EXTRACT_RE = re.compile(r"\bNPI\s+([12][0-9]{9})\b")
_ZIP3_BY_STATE: dict[str, tuple[tuple[int, int], ...]] = {
    "AL": ((350, 369),),
    "AK": ((995, 999),),
    "AZ": ((850, 865),),
    "AR": ((716, 729),),
    "CA": ((900, 961),),
    "CO": ((800, 816),),
    "CT": ((60, 69),),
    "DC": ((200, 205),),
    "DE": ((197, 199),),
    "FL": ((320, 349),),
    "GA": ((300, 319), (398, 399)),
    "HI": ((967, 968),),
    "IA": ((500, 528),),
    "ID": ((832, 838),),
    "IL": ((600, 629),),
    "IN": ((460, 479),),
    "KS": ((660, 679),),
    "KY": ((400, 427),),
    "LA": ((700, 714),),
    "MA": ((10, 27), (55, 55)),
    "MD": ((206, 219),),
    "ME": ((39, 49),),
    "MI": ((480, 499),),
    "MN": ((550, 567),),
    "MO": ((630, 658),),
    "MS": ((386, 397),),
    "MT": ((590, 599),),
    "NC": ((270, 289),),
    "ND": ((580, 588),),
    "NE": ((680, 693),),
    "NH": ((30, 38),),
    "NJ": ((70, 89),),
    "NM": ((870, 884),),
    "NV": ((889, 898),),
    "NY": ((5, 5), (63, 63), (100, 149)),
    "OH": ((430, 459),),
    "OK": ((730, 749),),
    "OR": ((970, 979),),
    "PA": ((150, 196),),
    "PR": ((6, 9),),
    "RI": ((28, 29),),
    "SC": ((290, 299),),
    "SD": ((570, 577),),
    "TN": ((370, 385),),
    "TX": ((733, 733), (750, 799), (885, 885)),
    "UT": ((840, 847),),
    "VA": ((201, 201), (220, 246)),
    "VT": ((50, 59),),
    "WA": ((980, 994),),
    "WI": ((530, 549),),
    "WV": ((247, 268),),
    "WY": ((820, 831),),
}


def _fail(msg: str) -> None:
    raise ValueError(f"oracle validation failed: {msg}")


def _ref_aba(d: str) -> bool:
    if len(d) != 9 or not d.isdigit() or d == "000000000":
        return False
    n = [int(c) for c in d]
    return (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])) % 10 == 0


def _ref_npi(d: str) -> bool:
    if len(d) != 10 or not d.isdigit() or d[0] not in ("1", "2"):
        return False
    total = 0
    for idx, ch in enumerate(reversed("80840" + d[:9])):
        v = int(ch) * (2 if idx % 2 == 0 else 1)
        total += v - 9 if v > 9 else v
    return ((10 - (total % 10)) % 10) == int(d[9])


def _ref_zip_ok(st: str, z: str) -> bool:
    ranges = _ZIP3_BY_STATE.get(st)
    if ranges is None or len(z) < 5 or not z[:5].isdigit():
        return False
    p = int(z[:3])
    return any(lo <= p <= hi for lo, hi in ranges)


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
                f"{doc.doc_id}: overlapping or out-of-bounds span"
                f" [{span.start_byte}, {span.end_byte})"
            )
        sliced = doc.raw_bytes[span.start_byte : span.end_byte]
        if sliced != span.surface_utf8:
            _fail(f"{doc.doc_id}: byte slice mismatch at [{span.start_byte}, {span.end_byte})")
        surf = unicodedata.normalize("NFKC", sliced.decode("utf-8"))
        prev_end = span.end_byte

        cls = span.entity_class
        if cls == "PER":
            toks = [t for t in surf.replace(",", " ").replace(".", " ").split() if t]
            if len(toks) < 2 or any(c.isdigit() for c in surf):
                _fail(f"{doc.doc_id}: invalid PER surface {surf!r}")
        elif cls == "EMAIL":
            compact = surf.replace(" ", "")
            if "@" not in compact or "." not in compact.partition("@")[2]:
                _fail(f"{doc.doc_id}: invalid EMAIL surface {surf!r}")
        elif cls == "CLM":
            if not surf.upper().startswith(("WGM-CLM-", "POL-", "WGP", "WGM", "CLM")):
                _fail(f"{doc.doc_id}: invalid CLM surface {surf!r}")
        elif cls == "PHN":
            main_digits = "".join(
                c for c in surf.lower().split("ext")[0].split("x")[0] if c.isdigit()
            )
            if len(main_digits) == 11 and main_digits.startswith("1"):
                main_digits = main_digits[1:]
            if len(main_digits) != 10 or main_digits[0] in "01" or main_digits[3] in "01":
                _fail(f"{doc.doc_id}: invalid PHN surface {surf!r}")
        elif cls == "DOB":
            before = (
                doc.raw_bytes[max(0, span.start_byte - 48) : span.start_byte]
                .decode("utf-8", "ignore")
                .lower()
            )
            after = (
                doc.raw_bytes[span.end_byte : min(len(doc.raw_bytes), span.end_byte + 32)]
                .decode("utf-8", "ignore")
                .lower()
            )
            tail = before.rsplit(";", 1)[-1]
            if (
                any(k in before for k in ("loss date", "collision date", "inspection date"))
                and "dob" not in tail
                and "birth" not in tail
            ):
                _fail(f"{doc.doc_id}: DOB hits loss-date cue {surf!r}")
            if not any(k in before + after for k in ("dob", "birth", "born")):
                _fail(f"{doc.doc_id}: DOB span lacks birth cue {surf!r}")
        elif cls == "ADDR":
            m_addr = _STATE_ZIP_TAIL_RE.search(surf)
            if m_addr is None or not _ref_zip_ok(m_addr.group(1), m_addr.group(2)):
                _fail(f"{doc.doc_id}: invalid USPS state/ZIP in ADDR {surf!r}")
        elif cls == "BANK":
            m_aba = _ABA_EXTRACT_RE.search(surf)
            if m_aba is None or not _ref_aba(m_aba.group(1)):
                _fail(f"{doc.doc_id}: invalid ABA mod-10 routing in BANK {surf!r}")
        elif cls == "MED" and surf.startswith("NPI "):
            m_npi = _NPI_EXTRACT_RE.search(surf)
            if m_npi is None or not _ref_npi(m_npi.group(1)):
                _fail(f"{doc.doc_id}: invalid Luhn NPI in MED {surf!r}")
        elif cls == "SSN":
            d = "".join(c for c in surf.translate(_OCR_MAP) if c.isdigit())
            if (
                len(d) != 9
                or int(d[:3]) in (0, 666)
                or int(d[5:]) == 0
                or (int(d[:3]) >= 900 and int(d[3:5]) not in _ITIN_G)
            ):
                _fail(f"{doc.doc_id}: invalid SSA SSN {surf!r}")


def validate_corpus_with_oracle(corpus: GeneratedCorpus) -> dict[str, Any]:
    """Verify span byte offsets, checksums, strata counts, and 3-way split isolation."""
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
