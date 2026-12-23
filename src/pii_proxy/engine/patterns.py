"""Linear-time google-re2 entity detectors across all 9 classes (ADR 001 / D1)."""

from __future__ import annotations

import unicodedata

import re2

from pii_proxy.engine.span_validators import (
    claim_id_valid,
    email_valid,
    nanp_phone_valid,
    person_name_valid,
)
from pii_proxy.engine.types import CandidateSpan, compile_re2
from pii_proxy.engine.validators import (
    aba_routing_valid,
    calendar_date_valid,
    dob_context_valid,
    npi_luhn_valid,
    parse_month_token,
    ssa_ssn_valid,
    usps_state_zip_valid,
)

_NW = r"\p{Lu}[\p{Ll}\p{M}'\x{2019}]{1,22}(?:-\p{Lu}[\p{Ll}\p{M}'\x{2019}]{1,22})*"
_PT = r"(?:de|del|van|von|da|di)"
_MON = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
    r"Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?"
)

ADDR_STREET_RE = compile_re2(
    r"\b[0-9]{1,6}(?:-[0-9A-Z]{1,4})?\s+(?:(?:N|S|E|W|NE|NW|SE|SW)\.?\s+)?"
    r"(?:[\p{Lu}\p{Ll}\p{M}0-9.'\x{2019}-]+\s+){1,5}"
    r"(?:Ave(?:nue)?|St(?:reet)?|Rd|Road|Blvd|Boulevard|Dr(?:ive)?|Ln|Lane|Ct|Court|"
    r"Pl(?:ace)?|Way|Pkwy|Parkway|Cir(?:cle)?|Ter(?:race)?|Hwy|Highway)\.?"
    r"(?:,?\s+(?:(?:Apt|Suite|Ste|Unit|#)\.?\s*[0-9A-Za-z-]+))?,?[\s\n]+"
    r"\p{Lu}[\p{Lu}\p{Ll}\p{M}.'\x{2019} -]{1,28},\s+([A-Z]{2})\s+([0-9]{5}(?:-[0-9]{4})?)\b"
)
ADDR_POBOX_RE = compile_re2(
    r"(?i:\bP\.?\s*O\.?\s+Box)\s+[0-9]{1,7},?[\s\n]+"
    r"\p{Lu}[\p{Lu}\p{Ll}\p{M}.'\x{2019} -]{1,28},\s+([A-Z]{2})\s+([0-9]{5}(?:-[0-9]{4})?)\b"
)
EMAIL_STD_RE = compile_re2(r"[A-Za-z0-9._%+-]{1,64}@[A-Za-z0-9.-]{2,190}\.[A-Za-z]{2,16}")
EMAIL_OCR_RE = compile_re2(
    r"[A-Za-z0-9._%+-]{1,64}\s?@\s?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\."
    r"(?:invalid|example|test|com|org|net|edu|gov|us|io|co)"
)
BANK_COMBO_RE = compile_re2(
    r"(?i:\b(?:ABA|Routing(?:\s*(?:No\.?|#))?|RTN)\s*[:#-]?\s*([0-9]{9})\s*"
    r"(?:/|,|;|\||-|\s+)\s*(?:Acct|Account)(?:\s*(?:No\.?|#))?\s*[:#-]?\s*([0-9]{6,17})\b)"
)
BANK_ABA_RE = compile_re2(r"(?i:\b(?:ABA|Routing(?:\s*(?:No\.?|#))?|RTN)\s*[:#-]?\s*([0-9]{9})\b)")
BANK_ACCT_RE = compile_re2(
    r"(?i:\b(?:disbursement\s+|settlement\s+)?(?:Acct|Account)(?:\s*(?:No\.?|#))?\s*[:#-]?\s*([0-9]{7,17})\b)"
)
SSN_SEP_RE = compile_re2(
    r"([0-9]{3})(?:-[ \t]*\r?\n?[ \t]*|[ ])([0-9]{2})(?:-[ \t]*\r?\n?[ \t]*|[ ])([0-9]{4})"
)
SSN_CUED_RE = compile_re2(
    r"(?i:\b(?:SSN|TIN|tax\s*id|social\s*security(?:\s*no\.?)?)\s*[:=#-]?\s*)"
    r"([0-9OIl]{3})(?:-[ \t]*\r?\n?[ \t]*|[ ]?)([0-9OIl]{2})"
    r"(?:-[ \t]*\r?\n?[ \t]*|[ ]?)([0-9OIl]{4})"
)
SSN_LAST4_RE = compile_re2(
    r"(?i:\b(?:SSN|TIN|tax\s*id)\s*(?:ending\s+in|last[- ]4)\s*[:=#-]?\s*)([0-9]{4})\b"
)
SSN_MASKED4_RE = compile_re2(r"(?:\*{3}|[Xx]{3})-(?:\*{2}|[Xx]{2})-([0-9]{4})\b")
CLM_KEY_RE = compile_re2(
    r"\b(?:WGM-CLM-[0-9OIl]{4}-[0-9OIl]{4,7}|POL-(?:WGM-)?[A-Z0-9]{2,6}-[0-9OIl]{4,8}|"
    r"(?:WGP|WGM|CLM)[0-9OIl]{7})\b"
)
MED_PREFIX_RE = compile_re2(r"\b(?:MRN|ENC)-(?:[0-9]{4}-)?[0-9]{5,10}\b")
MED_CUED_RE = compile_re2(
    r"(?i:\b(?:MRN|medical\s+record(?:\s+no\.?)?|chart\s*(?:#|no\.?|id)|encounter\s+id)\s*[:#-]?\s*)([0-9]{6,10})\b"
)
MED_NPI_CUED_RE = compile_re2(r"(?i:\bNPI\s*[:#-]?\s*([12][0-9]{9})\b)")
MED_NPI_BARE_RE = compile_re2(r"\b([12][0-9]{9})\b")
MED_NPI_CTX_RE = compile_re2(r"(?i:\b(?:npi|clinician|physician|provider|attending|dr\.|md|do)\b)")
PHN_NANP_RE = compile_re2(
    r"(?:\+1[\s.-]?|1-)?(?:\([2-9][0-9]{2}\)\s*|[2-9][0-9]{2}[\s.-])"
    r"[2-9][0-9]{2}[\s.-][0-9]{4}(?:\s*(?:ext\.?|x)\s*[0-9]{1,5})?"
)
DOB_ISO_RE = compile_re2(r"\b((?:19|20)[0-9]{2})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])\b")
DOB_SLASH_RE = compile_re2(r"\b(0?[1-9]|1[0-2])/(0?[1-9]|[12][0-9]|3[01])/((?:19|20)[0-9]{2})\b")
DOB_DMY_RE = compile_re2(rf"\b([0-3]?[0-9])\s+({_MON})\s+((?:19|20)[0-9]{{2}})\b")
DOB_MDY_RE = compile_re2(rf"\b({_MON})\s+([0-3]?[0-9]),\s*((?:19|20)[0-9]{{2}})\b")
PER_ROLE_RE = compile_re2(
    r"(?i:\b(?:insured\s+claimant|third-party\s+driver|treating\s+physician|attending\s+physician|"
    r"field\s+adjuster|desk\s+adjuster|claimant|insured|policyholder|driver|witness|patient|"
    r"physician|clinician|adjuster|payee|reported\s+by|caller)\s*[:=-]?\s+)"
    rf"({_NW}(?:\s+(?:\p{{Lu}}\.|{_NW}|{_PT})){{0,2}}\s+{_NW}(?:,\s*(?:Jr\.|Sr\.|II|III|MD|DO))?)"
)
PER_INV_RE = compile_re2(
    r"(?i:\b(?:claimant|insured|policyholder|patient|driver|witness|name)\s*:\s*)"
    rf"({_NW},\s+{_NW}(?:\s+\p{{Lu}}\.)?)"
)
PER_TITLE_RE = compile_re2(rf"\b((?:Dr|Mr|Mrs|Ms|Mx)\.\s+{_NW}(?:\s+\p{{Lu}}\.)?\s+{_NW})")
PER_MD_RE = compile_re2(rf"({_NW}(?:\s+\p{{Lu}}\.)?\s+{_NW},\s*(?:MD|DO))\b")
PER_MID_RE = compile_re2(rf"({_NW}\s+\p{{Lu}}\.\s+{_NW})")
SSN_CUE_NEAR_RE = compile_re2(r"(?i:\b(?:ssn|tin|tax\s*id|social\s*security)\b)")


def unicode_word_bounded(raw: bytes, start: int, end: int) -> bool:
    if start > 0:
        prev = raw[max(0, start - 4) : start].decode("utf-8", errors="ignore")
        if prev and (prev[-1].isalnum() or unicodedata.category(prev[-1]).startswith("M")):
            return False
    if end < len(raw):
        nxt = raw[end : min(len(raw), end + 8)].decode("utf-8", errors="ignore")
        if nxt and (nxt[0].isalnum() or unicodedata.category(nxt[0]).startswith("M")):
            return False
    return True


def _digit_bounded(raw: bytes, start: int, end: int) -> bool:
    if start > 0 and 48 <= raw[start - 1] <= 57:
        return False
    return not (end < len(raw) and 48 <= raw[end] <= 57)


def detect_candidates(
    raw: bytes,
    *,
    disabled_classes: frozenset[str] = frozenset(),
    disabled_rule_ids: frozenset[str] = frozenset(),
) -> list[CandidateSpan]:
    out: list[CandidateSpan] = []

    def add(cls: str, rule_id: str, s: int, e: int) -> None:
        if cls not in disabled_classes and rule_id not in disabled_rule_ids and s < e:
            out.append(CandidateSpan(cls, rule_id, s, e))

    if "ADDR" not in disabled_classes:
        for rid, rx in (("ADDR_STREET", ADDR_STREET_RE), ("ADDR_POBOX", ADDR_POBOX_RE)):
            for m in rx.finditer(raw):
                if usps_state_zip_valid(m.group(1).decode(), m.group(2).decode()):
                    add("ADDR", rid, m.start(), m.end())

    if "EMAIL" not in disabled_classes:
        for rid, rx in (("EMAIL_STD", EMAIL_STD_RE), ("EMAIL_OCR", EMAIL_OCR_RE)):
            for m in rx.finditer(raw):
                s, e = m.span()
                if unicode_word_bounded(raw, s, e) and email_valid(
                    raw[s:e].decode("utf-8", "ignore")
                ):
                    add("EMAIL", rid, s, e)

    if "BANK" not in disabled_classes:
        for m in BANK_COMBO_RE.finditer(raw):
            if aba_routing_valid(m.group(1).decode()):
                add("BANK", "BANK_COMBO", m.start(), m.end())
        for m in BANK_ABA_RE.finditer(raw):
            if aba_routing_valid(m.group(1).decode()):
                add("BANK", "BANK_ABA", m.start(), m.end())
        for m in BANK_ACCT_RE.finditer(raw):
            add("BANK", "BANK_ACCT", m.start(), m.end())

    if "SSN" not in disabled_classes:
        for m in SSN_SEP_RE.finditer(raw):
            s, e = m.span()
            cued = SSN_CUE_NEAR_RE.search(raw[max(0, s - 32) : s]) is not None
            if _digit_bounded(raw, s, e) and ssa_ssn_valid(
                m.group(1).decode(),
                m.group(2).decode(),
                m.group(3).decode(),
                separated=True,
                cued=cued,
            ):
                add("SSN", "SSN_SEP", s, e)
        for m in SSN_CUED_RE.finditer(raw):
            s, e = m.start(1), m.end(3)
            sep = (e - s) > 9
            if _digit_bounded(raw, s, e) and ssa_ssn_valid(
                m.group(1).decode(),
                m.group(2).decode(),
                m.group(3).decode(),
                separated=sep,
                cued=True,
            ):
                add("SSN", "SSN_CUED", s, e)
        for rid, rx in (("SSN_LAST4", SSN_LAST4_RE), ("SSN_MASKED4", SSN_MASKED4_RE)):
            for m in rx.finditer(raw):
                if m.group(1) != b"0000":
                    s, e = m.span(1) if rid == "SSN_LAST4" else m.span()
                    add("SSN", rid, s, e)

    if "CLM" not in disabled_classes:
        for m in CLM_KEY_RE.finditer(raw):
            s, e = m.span()
            if unicode_word_bounded(raw, s, e) and claim_id_valid(raw[s:e].decode()):
                add("CLM", "CLM_KEY", s, e)

    if "MED" not in disabled_classes:
        for m in MED_PREFIX_RE.finditer(raw):
            add("MED", "MED_PREFIX", m.start(), m.end())
        for m in MED_CUED_RE.finditer(raw):
            add("MED", "MED_CUED", m.start(1), m.end(1))
        for m in MED_NPI_CUED_RE.finditer(raw):
            if npi_luhn_valid(m.group(1).decode()):
                add("MED", "MED_NPI_CUED", m.start(), m.end())
        for m in MED_NPI_BARE_RE.finditer(raw):
            s, e = m.span(1)
            if npi_luhn_valid(m.group(1).decode()) and MED_NPI_CTX_RE.search(
                raw[max(0, s - 48) : min(len(raw), e + 32)]
            ):
                add("MED", "MED_NPI_CTX", s, e)

    if "PHN" not in disabled_classes:
        for m in PHN_NANP_RE.finditer(raw):
            if nanp_phone_valid(raw, m.start(), m.end()):
                add("PHN", "PHN_NANP", m.start(), m.end())

    if "DOB" not in disabled_classes:
        for m in DOB_ISO_RE.finditer(raw):
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if calendar_date_valid(y, mo, d) and dob_context_valid(raw, m.start(), m.end()):
                add("DOB", "DOB_ISO", m.start(), m.end())
        for m in DOB_SLASH_RE.finditer(raw):
            mo, d, y = int(m.group(1)), int(m.group(2)), int(m.group(3))
            if calendar_date_valid(y, mo, d) and dob_context_valid(raw, m.start(), m.end()):
                add("DOB", "DOB_SLASH", m.start(), m.end())
        for rid, rx, m_idx, d_idx in (("DOB_DMY", DOB_DMY_RE, 2, 1), ("DOB_MDY", DOB_MDY_RE, 1, 2)):
            for m in rx.finditer(raw):
                mo_opt = parse_month_token(m.group(m_idx).decode())
                d, y = int(m.group(d_idx)), int(m.group(3))
                if (
                    mo_opt
                    and calendar_date_valid(y, mo_opt, d)
                    and dob_context_valid(raw, m.start(), m.end())
                ):
                    add("DOB", rid, m.start(), m.end())

    if "PER" not in disabled_classes:
        anchored_names: set[bytes] = set()
        for rid, rx, grp in (
            ("PER_ROLE", PER_ROLE_RE, 1),
            ("PER_INV", PER_INV_RE, 1),
            ("PER_TITLE", PER_TITLE_RE, 1),
            ("PER_MD", PER_MD_RE, 1),
            ("PER_MID", PER_MID_RE, 1),
        ):
            for m in rx.finditer(raw):
                s, e = m.span(grp)
                surf = raw[s:e].decode("utf-8", errors="ignore")
                if unicode_word_bounded(raw, s, e) and person_name_valid(surf):
                    add("PER", rid, s, e)
                    anchored_names.add(raw[s:e])
        for name_bytes in sorted(anchored_names):
            esc_pat = re2.escape(name_bytes.decode("utf-8"))
            for m in compile_re2(esc_pat).finditer(raw):
                if unicode_word_bounded(raw, m.start(), m.end()):
                    add("PER", "PER_COREF", m.start(), m.end())

    return out
