"""String/span validators for NANP phones, emails, claim keys, and person names."""

from __future__ import annotations

import unicodedata

from pii_proxy.engine.types import compile_re2
from pii_proxy.engine.validators import normalize_ocr_digits

_PERSON_STOPWORDS: frozenset[str] = frozenset(
    {
        "adjuster",
        "adm",
        "ambulance",
        "apt",
        "attending",
        "auto",
        "ave",
        "avenue",
        "bank",
        "blvd",
        "bodily",
        "boulevard",
        "box",
        "center",
        "chart",
        "claim",
        "claimant",
        "claims",
        "clinic",
        "collision",
        "company",
        "counsel",
        "county",
        "court",
        "coverage",
        "damage",
        "date",
        "department",
        "desk",
        "disbursement",
        "district",
        "dob",
        "driver",
        "east",
        "emergency",
        "estimate",
        "evaluation",
        "fax",
        "field",
        "first",
        "fnol",
        "general",
        "group",
        "hail",
        "highway",
        "hospital",
        "injury",
        "inspection",
        "insurance",
        "insured",
        "intake",
        "lane",
        "literal",
        "loss",
        "medical",
        "memorial",
        "mitigation",
        "mutual",
        "name",
        "national",
        "north",
        "notice",
        "office",
        "orthopedic",
        "parkway",
        "patient",
        "payee",
        "physician",
        "place",
        "plaza",
        "policy",
        "policyholder",
        "property",
        "provider",
        "regional",
        "repair",
        "report",
        "reserve",
        "road",
        "routing",
        "settlement",
        "south",
        "state",
        "street",
        "suite",
        "summary",
        "triage",
        "trust",
        "unit",
        "valley",
        "vendor",
        "water",
        "weatherglass",
        "west",
        "witness",
        "jan",
        "january",
        "feb",
        "february",
        "mar",
        "march",
        "apr",
        "april",
        "may",
        "jun",
        "june",
        "jul",
        "july",
        "aug",
        "august",
        "sep",
        "sept",
        "september",
        "oct",
        "october",
        "nov",
        "november",
        "dec",
        "december",
    }
)

_PHONE_BAD_PREFIX_RE = compile_re2(r"(?i:(?:\$|usd|acct|aba|pol-|mrn-|clm-|enc-)\s*)$")


def nanp_phone_valid(raw: bytes, start: int, end: int) -> bool:
    before = raw[max(0, start - 10) : start]
    if _PHONE_BAD_PREFIX_RE.search(before) is not None:
        return False
    if start > 0 and chr(raw[start - 1]).isdigit():
        return False
    if end < len(raw) and chr(raw[end]).isdigit():
        return False
    text = raw[start:end].decode("utf-8", errors="ignore")
    main_part = text.lower().split("ext")[0].split("x")[0]
    digits = "".join(ch for ch in main_part if ch.isdigit())
    if len(digits) == 11 and digits.startswith("1"):
        digits = digits[1:]
    if len(digits) != 10:
        return False
    npa, nxx = digits[:3], digits[3:6]
    if npa[0] not in "23456789" or npa[1:] == "11":
        return False
    return nxx[0] in "23456789"


def email_valid(surface: str) -> bool:
    compact = surface.replace(" ", "")
    if "@" not in compact or len(compact) > 254:
        return False
    local, _, domain = compact.partition("@")
    if not (1 <= len(local) <= 64 and 4 <= len(domain) <= 253):
        return False
    if local.startswith(".") or local.endswith(".") or ".." in local or ".." in domain:
        return False
    labels = domain.split(".")
    if len(labels) < 2 or len(labels[-1]) < 2 or not labels[-1].isalpha():
        return False
    return all(
        1 <= len(lbl) <= 63 and not lbl.startswith("-") and not lbl.endswith("-") for lbl in labels
    )


def claim_id_valid(surface: str) -> bool:
    up = surface.upper()
    if up.startswith("WGM-CLM-"):
        parts = up.split("-")
        if len(parts) != 4:
            return False
        yr_s = normalize_ocr_digits(parts[2])
        ser_s = normalize_ocr_digits(parts[3])
        return yr_s.isdigit() and 1990 <= int(yr_s) <= 2035 and ser_s.isdigit() and len(ser_s) >= 4
    if up.startswith("POL-"):
        tail = normalize_ocr_digits(up[4:].replace("-", ""))
        return len(tail) >= 6 and any(ch.isdigit() for ch in tail)
    if len(up) == 10 and up[:3] in ("WGP", "WGM", "CLM"):
        tail = normalize_ocr_digits(up[3:])
        return sum(ch.isdigit() for ch in tail) >= 6
    return False


def person_name_valid(surface: str) -> bool:
    norm = unicodedata.normalize("NFKC", surface).strip()
    if len(norm) < 5 or any(ch.isdigit() for ch in norm):
        return False
    cleaned = norm.replace(",", " ").replace(".", " ")
    tokens = [tok for tok in cleaned.split() if tok]
    if len(tokens) < 2 or len(tokens) > 5:
        return False
    for tok in tokens:
        for sub in tok.split("-"):
            low = sub.strip("'\u2019").casefold()
            if not low:
                continue
            if low in _PERSON_STOPWORDS:
                return False
    return True
