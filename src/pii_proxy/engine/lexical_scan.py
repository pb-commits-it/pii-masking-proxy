"""Standalone linear-time google-re2 lexical/structural PII residual scanner for leak_gate.

Deliberately shares ZERO compiled regexes or validator functions with
`pii_proxy.engine.patterns`, `validators`, `span_validators`, or `types` so `leak_gate`
acts as an independent heuristic check (while honestly remaining blind to uncued
free-prose identifiers, and honestly able to false-block cue-word homonyms near
lookalike numbers). All patterns compile with `google-re2` (`max_mem = 4 MiB`,
strict O(n) DFA execution, zero backtracking). Explicit ASCII-alphanumeric boundary
checks ensure adjacent underscores or `[TYPE_...]` prefixes never hide a match.
"""

from __future__ import annotations

import calendar
import datetime as dt
from collections.abc import Callable
from typing import Any

import re2


def _lex_re2(pattern: str) -> Any:
    opts = re2.Options()
    opts.max_mem = 4 * 1024 * 1024
    opts.log_errors = False
    return re2.compile(pattern, opts)


_OCR_TRANS = str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1"})
_ITIN_G = frozenset({*range(50, 66), *range(70, 89), *range(90, 93), *range(94, 100)})

_SSN_CUE_RE = _lex_re2(
    r"(?i:(?:ssn|tin|tax\s*id|social\s*security|(?:her|his|my|their|claimant|insured)\s+social)|\[\\*ssn_)"
)
_SSN_GROUPED_RE = _lex_re2(
    r"([0-9OIl]{3})(?:\s*[-./_\x{2013}\x{2014}]\s*|\s*-\r?\n\s*|[ ])"
    r"([0-9OIl]{2})(?:\s*[-./_\x{2013}\x{2014}]\s*|\s*-\r?\n\s*|[ ])([0-9OIl]{4})"
)
_SSN_9_RE = _lex_re2(r"([0-9OIl]{9})")

_EMAIL_TOKEN_RE = _lex_re2(
    r"[\p{L}\p{N}_.%+-]{1,64}\s?@\s?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,16}"
)
_EMAIL_OBF_RE = _lex_re2(
    r"(?i:(?:email|e-mail|contact)\s+(?:is\s+)?)[\p{L}\p{N}_.+-]{1,40}\s+at\s+[A-Za-z0-9-]+\s+dot\s+(?:com|org|net|edu|gov|io)"
)

_BANK_ABA_CUE_RE = _lex_re2(
    r"(?i:(?:aba|rtn|routing|wire\s+(?:the\s+)?payout|ach\s+routing)|\[\\*bank_)"
)
_BANK_9_RE = _lex_re2(r"([0-9]{9})")
_BANK_ACCT_RE = _lex_re2(
    r"(?i:(?:(?:acct|account|checking\s+ending|savings\s+ending)|\[\\*bank_)(?:[\s:=#_-]{0,12}(?:no\.?|number|#))?[\s:=#_-]{0,12})([0-9]{7,17})"
)

_MED_PREFIX_RE = _lex_re2(r"(?:ENC|MRN)-(?:[0-9]{4}-)?[0-9]{5,11}")
_MED_CUED_ID_RE = _lex_re2(
    r"(?i:(?:(?:mrn|mr\s*#|med(?:ical)?\s+rec(?:ord)?|chart\s*(?:#|no\.?|id)|enc-)|\[\\*med_)[\s:=#_-]{0,12})"
    r"([A-Za-z]?[0-9]{2,4}(?:-[0-9]{3,7}){1,2}|[A-Za-z]?[0-9]{5,10})"
)
_MED_NPI_CUE_RE = _lex_re2(r"(?i:(?:npi|clinician|attending|physician|provider)|\[\\*med_)")
_MED_NPI_10_RE = _lex_re2(r"((?:1|2)[0-9]{9})")

_PHN_FMT_RE = _lex_re2(
    r"(?:\+1[\s.-]?|1-)?(?:\([2-9][0-9]{2}\)\s*[2-9][0-9]{2}[\s.-]?[0-9]{4}|"
    r"[2-9][0-9]{2}[\s.-][2-9][0-9]{2}[\s.-][0-9]{4})"
)
_PHN_ADJ_CUE_RE = _lex_re2(
    r"(?i:(?:(?:(?:cell|mobile)(?:\s+(?:phone|no\.?|number|#))?|phone|tel(?:ephone)?|callback|fax|call\s+(?:me|her|him|us)(?:\s+(?:at|on))?|reach\s+(?:her|him|them|me)\s+(?:at|on))|\[\\*phn_)(?:[\s:=#_-]{0,12}(?:no\.?|number|is))?[\s:=#_-]{0,12})([2-9][0-9]{2}[2-9][0-9]{6})"
)
_PHN_INTL_RE = _lex_re2(r"\+[1-9][0-9]{0,2}[\s.-][0-9][\s0-9.-]{5,13}[0-9]")
_PHN_INTL_CUE_RE = _lex_re2(
    r"(?i:(?:phone|tel|telephone|cell|mobile|callback|fax|whatsapp|call\s+(?:me|her|him|us)|reach\s+(?:her|him|them|me)\s+(?:at|on))|\[\\*phn_)"
)

_CLM_KEY_RE = _lex_re2(
    r"(?:WGM-CLM-[12][09OIl][0-9OIl]{2}-[0-9OIl]{4,8}|"
    r"POL-[A-Z0-9]{2,6}(?:-[A-Z0-9OIl]{2,8}){1,2}|"
    r"(?:CLM|WGM|WGP)[0-9OIl]{7})"
)

_DOB_CUE_RE = _lex_re2(
    r"(?i:(?:d\.?o\.?b\.?|date\s+of\s+birth|birth\s*date|born(?:\s+on)?)|\[\\*dob_)"
)
_NON_DOB_CUE_RE = _lex_re2(
    r"(?i:\b(?:(?:loss|incident|inspection|accident|collision|report|filing|service|effective|policy|repair|discharge|admission)\s+date|fnol\s+taken|dol)\b)"
)
_DOB_NUM_RE = _lex_re2(
    r"(?:((?:19|20)[0-9]{2})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])|"
    r"(0?[1-9]|1[0-2])[/-](0?[1-9]|[12][0-9]|3[01])[/-]((?:19|20)?[0-9]{2}))"
)
_DOB_WRITTEN_RE = _lex_re2(
    r"(?i:(?:dob|date\s+of\s+birth|born(?:\s+on)?)\b[^.\n]{0,28}?)"
    r"((?:[0-3]?[0-9][\s-]+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z.]*[\s-]+(?:19|20)[0-9]{2}|"
    r"(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z.]*\s+[0-3]?[0-9](?:st|nd|rd|th)?,?\s+(?:19|20)[0-9]{2}))"
)
_CLAUSE_SPLIT_RE = _lex_re2(r"[;()\n]")

_ADDR_ZIP_RE = _lex_re2(
    r"(?:[0-9]{1,6}\s+[^,\[\]\r\n]{3,60}|(?i:P\.?\s*O\.?\s+Box\s+[0-9]{1,7})),\s*(?:[^,\[\]\r\n]{2,32},?\s+){1,2}[A-Z]{2}\s+[0-9]{5}(?:-[0-9]{4})?"
)

_LEX_NW = r"\p{Lu}[\p{L}\p{M}'\x{2019}-]{1,24}"
_LEX_PT = r"(?:de[ \t]+la|de[ \t]+los|van[ \t]+der|de|del|da|dos|van|von|di|du|la|le)"
_LEX_BRK12 = r"(?:(?:\r?\n|\r|\f|\x0b)[ \t]*)+"
_LEX_BRK02 = r"(?:(?:\r?\n|\r|\f|\x0b)[ \t]*)*"
_LEX_ROLE_NAME_SFX = r"(?:(?:'s|\x{2019}s)?[ \t]+(?i:(?:(?:full|legal|printed)[ \t]+)?name)\b)?"
_LEX_CUE_SEP = (
    rf"[ \t]*(?:[:=|-][ \t]*\|?[ \t]*{_LEX_BRK02}|,[ \t]*(?:{_LEX_BRK12}|[ \t]+)|"
    rf"[ \t]*{_LEX_BRK12}|[ \t]+)"
)
_LEX_NAME_HDR = (
    r"(?:(?i:\b(?:full|legal|printed|claimant|insured|policyholder|patient|driver|witness)"
    rf"[ \t]+)?(?i:\bname)[ \t]*[:=|][ \t]*\|?[ \t]*{_LEX_BRK02}|"
    rf"(?i:\b(?:full|legal|printed)[ \t]+name)[ \t]*{_LEX_BRK12}|"
    rf"(?:^|[\r\n\f\x0b|])[ \t]*(?i:name)[ \t]*{_LEX_BRK12})"
)
_LEX_ROLES_CORE = (
    r"(?i:\b(?:insured[ \t]+claimant|third-party[ \t]+driver|other[ \t]+driver|"
    r"attending[ \t]+physician|treating[ \t]+physician|field[ \t]+adjuster|desk[ \t]+adjuster|"
    r"claimant|insured|policyholder|patient|witness|caller|driver|payee|adjuster|"
    r"physician|clinician|reported[ \t]+by|spouse|husband|wife))"
)
_PER_ROLE_RE = _lex_re2(
    rf"(?:{_LEX_ROLES_CORE}{_LEX_ROLE_NAME_SFX}{_LEX_CUE_SEP}|{_LEX_NAME_HDR})"
    rf"({_LEX_NW}(?:[ \t]+(?:\p{{Lu}}\.|{_LEX_NW}|{_LEX_PT})){{0,2}}[ \t]+{_LEX_NW})"
)
_PER_TITLE_RE = _lex_re2(
    rf"\b((?:Dr|Mr|Mrs|Ms|Mx)\.?[ \t]+(?:\p{{Lu}}\.[ \t]+)?{_LEX_NW}"
    rf"(?:[ \t]+\p{{Lu}}\.)?(?:[ \t]+{_LEX_NW})?)"
)
_PER_INV_RE = _lex_re2(
    rf"(?:{_LEX_ROLES_CORE}{_LEX_ROLE_NAME_SFX}{_LEX_CUE_SEP}|{_LEX_NAME_HDR})"
    rf"({_LEX_NW},[ \t]+{_LEX_NW}(?:[ \t]+\p{{Lu}}\.)?)"
)
_LEX_FOLLOW_COLON_RE = _lex_re2(r"^[ \t]*(?::|(?:of[ \t]+)?[\p{L}\p{N}.#-]{1,16}:)")

_INVOICE_CUE_RE = _lex_re2(
    r"(?i:(?:\b(?:invoice|parts\s+order|purchase\s+order|po\s*#|vin|estimate\s*#|voucher|lot\s*#|docket|report\s*#|sheet\s*#|campaign|folio|batch)\b|\$|\busd\b))"
)
_SMUGGLED_PLACEHOLDER_RE = _lex_re2(
    r"\[\\*(PER|SSN|CLM|DOB|PHN|EMAIL|ADDR|BANK|MED)_([^\[\]\r\n]{1,120})\]"
)


def _is_ascii_alnum(ch: str) -> bool:
    o = ord(ch)
    return (48 <= o <= 57) or (65 <= o <= 90) or (97 <= o <= 122)


def _alnum_left_ok(text: str, start: int) -> bool:
    return start == 0 or not _is_ascii_alnum(text[start - 1])


def _alnum_right_ok(text: str, end: int) -> bool:
    return end >= len(text) or not _is_ascii_alnum(text[end])


def _alnum_bounded(text: str, start: int, end: int) -> bool:
    return _alnum_left_ok(text, start) and _alnum_right_ok(text, end)


def _digit_left_alnum_right_ok(text: str, start: int, end: int) -> bool:
    if start > 0 and "0" <= text[start - 1] <= "9":
        return False
    return _alnum_right_ok(text, end)


def _cue_search(rx: Any, ctx: str) -> bool:
    for m in rx.finditer(ctx):
        s, e = m.span()
        matched = m.group(0)
        if matched.startswith("["):
            return True
        if _alnum_left_ok(ctx, s) and (not _is_ascii_alnum(matched[-1]) or _alnum_right_ok(ctx, e)):
            return True
    return False


def _cue_prefix_ok(text: str, start: int, matched_full: str) -> bool:
    return matched_full.startswith("[") or _alnum_left_ok(text, start)


def _byte_span(text: str, char_start: int, char_end: int) -> tuple[int, int]:
    b_start = len(text[:char_start].encode("utf-8"))
    b_end = b_start + len(text[char_start:char_end].encode("utf-8"))
    return b_start, b_end


def _smuggled_for_class(text: str, target_cls: str) -> tuple[str, int, int] | None:
    for m in _SMUGGLED_PLACEHOLDER_RE.finditer(text):
        if m.group(1) != target_cls:
            continue
        inner = m.group(2).strip()
        if not inner:
            continue
        if inner.isdigit() and len(inner) <= 3:
            continue
        return "LEX_SMUGGLED_PLACEHOLDER", *_byte_span(text, m.start(), m.end())
    return None


def _aba_ok(d: str) -> bool:
    if len(d) != 9 or not d.isdigit() or d == "000000000":
        return False
    fed = int(d[:2])
    if not (1 <= fed <= 12 or 21 <= fed <= 32 or 61 <= fed <= 72 or fed == 80):
        return False
    n = [int(c) for c in d]
    return (3 * (n[0] + n[3] + n[6]) + 7 * (n[1] + n[4] + n[7]) + (n[2] + n[5] + n[8])) % 10 == 0


def _npi_ok(d: str) -> bool:
    if len(d) != 10 or not d.isdigit() or d[0] not in ("1", "2"):
        return False
    payload = "80840" + d[:9]
    total = 0
    for idx, ch in enumerate(reversed(payload)):
        v = int(ch) * (2 if idx % 2 == 0 else 1)
        total += v - 9 if v > 9 else v
    return ((10 - (total % 10)) % 10) == int(d[9])


def _ssa_ok(a_s: str, g_s: str, s_s: str) -> bool:
    if not (a_s.isdigit() and g_s.isdigit() and s_s.isdigit()):
        return False
    a, g, s = int(a_s), int(g_s), int(s_s)
    if a in (0, 666) or s == 0:
        return False
    return not (a >= 900 and g not in _ITIN_G)


def _scan_ssn(text: str) -> tuple[str, int, int] | None:
    for m in _SSN_GROUPED_RE.finditer(text):
        s_idx, e_idx = m.span()
        if not _alnum_bounded(text, s_idx, e_idx) or (s_idx > 0 and text[s_idx - 1] == "$"):
            continue
        a, g, s = (m.group(i).translate(_OCR_TRANS) for i in (1, 2, 3))
        cued = _cue_search(_SSN_CUE_RE, text[max(0, s_idx - 44) : s_idx])
        has_punct = any(sep in m.group(0) for sep in ("-", ".", "/", "_", "\u2013", "\u2014"))
        if (
            (m.group(0).isdigit() or cued or has_punct)
            and _ssa_ok(a, g, s)
            and (int(g) != 0 or cued or has_punct)
        ):
            rule = "RES_SSN_3_2_4_WRAP" if "\n" in m.group(0) else "LEX_SSN_GROUPED_3_2_4"
            return rule, *_byte_span(text, s_idx, e_idx)
    for m in _SSN_9_RE.finditer(text):
        s_idx, e_idx = m.span()
        if not _digit_left_alnum_right_ok(text, s_idx, e_idx):
            continue
        ctx = text[max(0, s_idx - 44) : s_idx]
        d = m.group(1).translate(_OCR_TRANS)
        if (
            _cue_search(_SSN_CUE_RE, ctx)
            and _INVOICE_CUE_RE.search(ctx) is None
            and _ssa_ok(d[:3], d[3:5], d[5:])
        ):
            return "LEX_SSN_CUED_9", *_byte_span(text, s_idx, e_idx)
    return _smuggled_for_class(text, "SSN")


def _scan_email(text: str) -> tuple[str, int, int] | None:
    m = _EMAIL_TOKEN_RE.search(text)
    if m:
        return "LEX_EMAIL_TOKEN", *_byte_span(text, m.start(), m.end())
    for m_obf in _EMAIL_OBF_RE.finditer(text):
        if _alnum_bounded(text, m_obf.start(), m_obf.end()):
            return "LEX_EMAIL_OBFUSCATED", *_byte_span(text, m_obf.start(), m_obf.end())
    return _smuggled_for_class(text, "EMAIL")


def _scan_bank(text: str) -> tuple[str, int, int] | None:
    for m in _BANK_9_RE.finditer(text):
        s_idx, e_idx = m.span()
        if not _digit_left_alnum_right_ok(text, s_idx, e_idx):
            continue
        ctx = text[max(0, s_idx - 48) : min(len(text), e_idx + 24)]
        if (
            _cue_search(_BANK_ABA_CUE_RE, ctx)
            and _INVOICE_CUE_RE.search(ctx) is None
            and _aba_ok(m.group(1))
        ):
            return "LEX_BANK_CUED_ABA", *_byte_span(text, s_idx, e_idx)
    for m_ac in _BANK_ACCT_RE.finditer(text):
        if _cue_prefix_ok(text, m_ac.start(), m_ac.group(0)) and _alnum_right_ok(text, m_ac.end(1)):
            return "LEX_BANK_CUED_ACCT", *_byte_span(text, m_ac.start(), m_ac.end())
    return _smuggled_for_class(text, "BANK")


def _scan_med(text: str) -> tuple[str, int, int] | None:
    for m_pref in _MED_PREFIX_RE.finditer(text):
        if _alnum_bounded(text, m_pref.start(), m_pref.end()):
            return "LEX_MED_CLINICAL_ID", *_byte_span(text, m_pref.start(), m_pref.end())
    for m_p in _MED_CUED_ID_RE.finditer(text):
        if _cue_prefix_ok(text, m_p.start(), m_p.group(0)) and _alnum_right_ok(text, m_p.end(1)):
            return "LEX_MED_CLINICAL_ID", *_byte_span(text, m_p.start(), m_p.end())
    for m in _MED_NPI_10_RE.finditer(text):
        s_idx, e_idx = m.span()
        if not _digit_left_alnum_right_ok(text, s_idx, e_idx):
            continue
        ctx = text[max(0, s_idx - 48) : min(len(text), e_idx + 28)]
        if (
            _cue_search(_MED_NPI_CUE_RE, ctx)
            and _INVOICE_CUE_RE.search(ctx) is None
            and _npi_ok(m.group(1))
        ):
            return "LEX_MED_CUED_NPI", *_byte_span(text, s_idx, e_idx)
    return _smuggled_for_class(text, "MED")


def _scan_phone(text: str) -> tuple[str, int, int] | None:
    low = text.lower()
    for m_fmt in _PHN_FMT_RE.finditer(text):
        s_idx, e_idx = m_fmt.span()
        matched = m_fmt.group(0)
        if not _alnum_right_ok(text, e_idx):
            continue
        if not matched.startswith(("(", "+")) and (
            not _alnum_left_ok(text, s_idx) or (s_idx > 0 and text[s_idx - 1] == "$")
        ):
            continue
        before = low[max(0, s_idx - 18) : s_idx]
        if not any(k in before for k in ("$", "usd", "pol-", "mrn-", "clm-", "aba")):
            return "LEX_PHN_FORMATTED", *_byte_span(text, s_idx, e_idx)
    for m_adj in _PHN_ADJ_CUE_RE.finditer(text):
        if not _cue_prefix_ok(text, m_adj.start(), m_adj.group(0)) or not _alnum_right_ok(
            text, m_adj.end(1)
        ):
            continue
        before_adj = text[max(0, m_adj.start() - 24) : m_adj.start(1)]
        if _INVOICE_CUE_RE.search(before_adj) is None:
            return "LEX_PHN_CUED", *_byte_span(text, m_adj.start(1), m_adj.end(1))
    for m_intl in _PHN_INTL_RE.finditer(text):
        if not _alnum_right_ok(text, m_intl.end()):
            continue
        ctx = text[max(0, m_intl.start() - 44) : m_intl.start()]
        if _cue_search(_PHN_INTL_CUE_RE, ctx):
            return "LEX_PHN_CUED", *_byte_span(text, m_intl.start(), m_intl.end())
    return _smuggled_for_class(text, "PHN")


def _scan_clm(text: str) -> tuple[str, int, int] | None:
    for m in _CLM_KEY_RE.finditer(text):
        if _alnum_bounded(text, m.start(), m.end()):
            return "LEX_CLM_KEY", *_byte_span(text, m.start(), m.end())
    return _smuggled_for_class(text, "CLM")


def _last_clause(before: str) -> str:
    last_end = 0
    for m in _CLAUSE_SPLIT_RE.finditer(before):
        last_end = m.end()
    return before[last_end:]


def _scan_dob(text: str) -> tuple[str, int, int] | None:
    max_y = max(2026, dt.date.today().year)
    for m in _DOB_NUM_RE.finditer(text):
        s_idx, e_idx = m.span()
        if not _alnum_bounded(text, s_idx, e_idx):
            continue
        before = text[max(0, s_idx - 56) : s_idx]
        clause = _last_clause(before)
        if _NON_DOB_CUE_RE.search(clause) is not None or not _cue_search(_DOB_CUE_RE, clause):
            continue
        if m.group(1):
            y, mo, d = int(m.group(1)), int(m.group(2)), int(m.group(3))
        else:
            mo, d, y_raw = int(m.group(4)), int(m.group(5)), int(m.group(6))
            pivot_y2 = max_y % 100
            y = (2000 + y_raw if y_raw <= pivot_y2 else 1900 + y_raw) if y_raw < 100 else y_raw
        if 1900 <= y <= max_y and 1 <= d <= calendar.monthrange(y, mo)[1]:
            return "LEX_DOB_CUED", *_byte_span(text, s_idx, e_idx)
    for m_w in _DOB_WRITTEN_RE.finditer(text):
        if _alnum_left_ok(text, m_w.start()) and _alnum_bounded(text, m_w.start(1), m_w.end(1)):
            return "LEX_DOB_WRITTEN", *_byte_span(text, m_w.start(), m_w.end())
    return _smuggled_for_class(text, "DOB")


def _scan_addr(text: str) -> tuple[str, int, int] | None:
    for m in _ADDR_ZIP_RE.finditer(text):
        if _alnum_bounded(text, m.start(), m.end()):
            return "LEX_ADDR_ZIP", *_byte_span(text, m.start(), m.end())
    return _smuggled_for_class(text, "ADDR")


_PER_NON_NAME_WORDS = frozenset(
    {
        "adjuster",
        "assigned",
        "carrier",
        "claim",
        "claims",
        "clinic",
        "company",
        "coverage",
        "damage",
        "date",
        "department",
        "dob",
        "dx",
        "email",
        "emergency",
        "estimate",
        "field",
        "full",
        "hospital",
        "id",
        "injury",
        "inspection",
        "intake",
        "invoice",
        "legal",
        "loss",
        "medical",
        "mrn",
        "name",
        "no",
        "notice",
        "npi",
        "number",
        "office",
        "phone",
        "police",
        "policy",
        "printed",
        "record",
        "records",
        "repair",
        "report",
        "schedule",
        "settlement",
        "ssn",
        "state",
        "statement",
        "summary",
        "team",
        "tin",
        "triage",
        "value",
        "vehicle",
    }
)


_PER_COLON_QUALIFIERS = frozenset(
    {
        "admission",
        "billing",
        "body",
        "chief",
        "daytime",
        "discharge",
        "effective",
        "employment",
        "expiration",
        "filing",
        "home",
        "license",
        "mailing",
        "marital",
        "member",
        "paid",
        "police",
        "primary",
        "prior",
        "rental",
        "repair",
        "service",
        "street",
        "subscriber",
        "towing",
        "work",
    }
)


_LEX_PARTICLE_WORDS = frozenset(
    {"de", "del", "da", "dos", "la", "le", "los", "las", "van", "der", "den", "von", "di", "du"}
)


def _lex_word_spans(seg: str, base_s: int) -> list[tuple[int, int]]:
    out: list[tuple[int, int]] = []
    i = 0
    n = len(seg)
    while i < n:
        while i < n and seg[i].isspace():
            i += 1
        if i >= n:
            break
        j = i
        while j < n and not seg[j].isspace():
            j += 1
        out.append((base_s + i, base_s + j))
        i = j
    return out


def _valid_lex_per(candidate: str) -> bool:
    if any(ch.isdigit() for ch in candidate):
        return False
    words = [w.strip(".,") for w in candidate.split() if w.strip(".,")]
    if len(words) < 2:
        return False
    if not words[0][0].isupper() or not words[-1][0].isupper():
        return False
    for mid in words[1:-1]:
        if not mid[0].isupper() and mid.lower() not in _LEX_PARTICLE_WORDS:
            return False
    low_words = {w.lower() for w in words}
    return not bool(low_words & _PER_NON_NAME_WORDS)


def _scan_per(text: str) -> tuple[str, int, int] | None:
    for rx in (_PER_ROLE_RE, _PER_TITLE_RE, _PER_INV_RE):
        for m in rx.finditer(text):
            base_s, base_e = m.span(1)
            toks = _lex_word_spans(text[base_s:base_e], base_s)
            if len(toks) < 2:
                continue
            max_k = len(toks)
            while max_k > 2:
                ts, te = toks[max_k - 1]
                w_low = text[ts:te].strip(".,:").lower()
                tail_after = text[te : min(len(text), te + 28)]
                if text[te : te + 1] == ":" or (
                    _LEX_FOLLOW_COLON_RE.search(tail_after) is not None
                    and (w_low in _PER_NON_NAME_WORDS or w_low in _PER_COLON_QUALIFIERS)
                ):
                    max_k -= 1
                else:
                    break
            for k in range(max_k, 1, -1):
                cand_e = toks[k - 1][1]
                if k < len(toks) and text[cand_e - 1 : cand_e] == ",":
                    cand_e -= 1
                if cand_e <= base_s:
                    continue
                cand = text[base_s:cand_e]
                right_ok = cand_e >= len(text) or not text[cand_e].isalnum()
                if right_ok and _valid_lex_per(cand):
                    return "LEX_PER_CUED", *_byte_span(text, base_s, cand_e)
    return _smuggled_for_class(text, "PER")


LEXICAL_SWEEP_RULES: tuple[tuple[str, Callable[[str], tuple[str, int, int] | None]], ...] = (
    ("SSN", _scan_ssn),
    ("EMAIL", _scan_email),
    ("BANK", _scan_bank),
    ("MED", _scan_med),
    ("PHN", _scan_phone),
    ("CLM", _scan_clm),
    ("DOB", _scan_dob),
    ("ADDR", _scan_addr),
    ("PER", _scan_per),
)
