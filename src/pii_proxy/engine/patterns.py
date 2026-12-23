"""Linear-time google-re2 entity detectors across all 9 classes (ADR 001 / D1)."""

from __future__ import annotations

import datetime as dt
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

_NW_CORE = r"(?:Mc|Mac|[ODL]['\x{2019}])?\p{Lu}[\p{Ll}\p{M}'\x{2019}]{1,22}"
_NW = rf"{_NW_CORE}(?:-{_NW_CORE})*"
_PT = (
    r"(?:de[ \t]+la|de[ \t]+los|de[ \t]+las|van[ \t]+der|van[ \t]+den|"
    r"de|del|da|dos|van|von|di|du|la|le)"
)
_MON = (
    r"(?:Jan(?:uary)?|Feb(?:ruary)?|Mar(?:ch)?|Apr(?:il)?|May|Jun(?:e)?|Jul(?:y)?|"
    r"Aug(?:ust)?|Sep(?:t(?:ember)?)?|Oct(?:ober)?|Nov(?:ember)?|Dec(?:ember)?)\.?"
)
_THOROUGH = (
    r"(?:Ave(?:nue)?|St(?:reet)?|Rd|Road|Blvd|Boulevard|Dr(?:ive)?|Ln|Lane|Ct|Court|"
    r"Pl(?:ace)?|Way|Pkwy|Parkway|Cir(?:cle)?|Ter(?:race)?|Hwy|Highway)\.?"
)
_SSN_SEP = r"(?:\s*[-.\x{2013}\x{2014}]\s*|\s*-\r?\n[ \t]*|[ ])"
_SSN_CUED_SEP = r"(?:\s*[-./_\x{2013}\x{2014}]\s*|\s*-\r?\n[ \t]*|[ ])"
_UNICODE_HYPHENS = frozenset({"\u2010", "\u2011", "\u2012", "\u2212", "\ufe63", "\uff0d"})
_UNICODE_LINE_BREAKS = frozenset({"\u0085", "\u2028", "\u2029"})
_PER_FIELD_TERMINATORS = frozenset(
    {
        "aba",
        "accident",
        "account",
        "acct",
        "addr",
        "address",
        "adjuster",
        "amount",
        "assigned",
        "attending",
        "bank",
        "birth",
        "callback",
        "caller",
        "carrier",
        "cell",
        "chart",
        "claim",
        "claimant",
        "claims",
        "clinic",
        "clinician",
        "clm",
        "code",
        "collision",
        "coverage",
        "damage",
        "date",
        "deductible",
        "desk",
        "dob",
        "driver",
        "dx",
        "email",
        "fax",
        "field",
        "file",
        "full",
        "garaging",
        "hospital",
        "hx",
        "id",
        "incident",
        "injury",
        "insured",
        "legal",
        "limit",
        "location",
        "loss",
        "mailing",
        "make",
        "mobile",
        "model",
        "mrn",
        "name",
        "no",
        "notes",
        "npi",
        "num",
        "number",
        "passenger",
        "patient",
        "payee",
        "phn",
        "phone",
        "physician",
        "pol",
        "policy",
        "policyholder",
        "printed",
        "property",
        "provider",
        "ref",
        "reference",
        "remarks",
        "reserve",
        "routing",
        "rx",
        "ssn",
        "status",
        "tax",
        "tel",
        "telephone",
        "time",
        "tin",
        "treating",
        "vehicle",
        "vin",
        "witness",
        "year",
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
_PER_TOKEN_RE = compile_re2(r"[^\s]+")
_PER_FOLLOWING_COLON_RE = compile_re2(r"^[ \t]*(?::|(?:of[ \t]+)?[A-Za-z0-9.#-]{1,15}:)")

ADDR_STREET_RE = compile_re2(
    rf"[0-9]{{1,6}}(?:-[0-9A-Z]{{1,4}})?\s+(?:(?:N|S|E|W|NE|NW|SE|SW)\.?\s+)?"
    rf"(?:[\p{{Lu}}\p{{Ll}}\p{{M}}0-9.'\x{{2019}}-]+\s+){{1,5}}{_THOROUGH}"
    r"(?:\s+(?:N|S|E|W|NE|NW|SE|SW)\.?)?"
    r"(?:,?\s+(?:(?:Apt|Suite|Ste|Unit|#)\.?\s*[0-9A-Za-z-]+))?,?[\s\n]+"
    r"\p{Lu}[\p{Lu}\p{Ll}\p{M}.'\x{2019} -]{1,24}(?:,\s+|\s+)"
    r"([A-Z]{2}|\p{Lu}[\p{Ll}]+(?:\s+\p{Lu}[\p{Ll}]+)?)\s+([0-9]{5}(?:-[0-9]{4})?)"
)
ADDR_POBOX_RE = compile_re2(
    r"(?i:P\.?\s*O\.?\s+Box)\s+[0-9]{1,7},?[\s\n]+"
    r"\p{Lu}[\p{Lu}\p{Ll}\p{M}.'\x{2019} -]{1,28}(?:,\s+|\s+)"
    r"([A-Z]{2}|\p{Lu}[\p{Ll}]+(?:\s+\p{Lu}[\p{Ll}]+)?)\s+([0-9]{5}(?:-[0-9]{4})?)"
)
ADDR_CUED_NOZIP_RE = compile_re2(
    r"(?i:\b(?:in\s+front\s+of|resides\s+at|located\s+at|mailing\s+address|loss\s+address)\s*[:=-]?\s+)"
    rf"([0-9]{{1,6}}\s+(?:(?:N|S|E|W|NE|NW|SE|SW)\.?\s+)?(?:\p{{Lu}}[\p{{Ll}}\p{{M}}.'\x{{2019}}-]+\s+){{1,3}}{_THOROUGH})"
)
EMAIL_STD_RE = compile_re2(r"[\p{L}\p{M}0-9._%+-]{1,64}@[A-Za-z0-9.-]{2,190}\.[A-Za-z]{2,16}")
EMAIL_OCR_RE = compile_re2(
    r"[A-Za-z0-9._%+-]{1,64}\s?@\s?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\."
    r"(?:invalid|example|test|com|org|net|edu|gov|us|io|co)"
)
BANK_COMBO_RE = compile_re2(
    r"(?i:\b(?:(?:ABA|Routing(?:\s*(?:No\.?|#))?|RTN|wire(?:\s+the)?\s+payout\s+to)\s*[:=#_-]?\s*)([0-9]{9})\s*"
    r"(?:/|,|;|\||-|\s+)\s*(?:Acct|Account)(?:\s*(?:No\.?|#))?\s*[:=#_-]?\s*([0-9]{6,17}))"
)
BANK_ABA_RE = compile_re2(r"(?i:\b(?:ABA|Routing(?:\s*(?:No\.?|#))?|RTN)\s*[:=#_-]?\s*([0-9]{9}))")
BANK_ACCT_RE = compile_re2(
    r"(?i:\b(?:disbursement\s+|settlement\s+)?(?:(?:Acct|Account)(?:\s*(?:No\.?|#))?|"
    r"(?:checking|savings)\s+ending)\s*[:=#_-]?\s*([0-9]{7,17}))"
)
SSN_SEP_RE = compile_re2(rf"([0-9]{{3}}){_SSN_SEP}([0-9]{{2}}){_SSN_SEP}([0-9]{{4}})")
SSN_ALT_SEP_RE = compile_re2(r"([0-9]{3})([/_])([0-9]{2})([/_])([0-9]{4})")
SSN_CUED_RE = compile_re2(
    r"(?i:\b(?:full\s+SSN|SSN|TIN|tax\s*id|social(?:\s*security)?(?:\s*(?:no\.?|is))?)\s*[:=#_-]?\s*)"
    rf"([0-9OIl]{{3}})(?:{_SSN_CUED_SEP}|)([0-9OIl]{{2}})(?:{_SSN_CUED_SEP}|)([0-9OIl]{{4}})"
)
SSN_LAST4_RE = compile_re2(
    r"(?i:\b(?:SSN|TIN|tax\s*id)(?:\s+on\s+file)?\s*"
    r"(?:ending(?:\s+in)?|ends|last[- ]4)\s*[:=#_-]?\s*)([0-9]{4})"
)
SSN_MASKED4_RE = compile_re2(r"(?:\*{3}|[Xx]{3})-(?:\*{2}|[Xx]{2})-([0-9]{4})")
CLM_KEY_RE = compile_re2(
    r"(?:WGM-CLM-[0-9OIl]{4}-[0-9OIl]{4,7}|POL-(?:WGM-)?[A-Z0-9]{2,6}-[0-9OIl]{4,8}|"
    r"(?:WGP|WGM|CLM)[0-9OIl]{7})"
)
MED_PREFIX_RE = compile_re2(r"(?:MRN|ENC)-(?:[0-9]{4}-)?[0-9]{5,10}")
MED_CUED_RE = compile_re2(
    r"(?i:\b(?:MRN|MR\s*#|med(?:ical)?\s+rec(?:ord)?(?:\s+no\.?)?|chart\s*(?:#|no\.?|id)|encounter\s+id)\s*[:#-]?\s*)"
    r"([A-Z]?[0-9]{2,4}(?:-[0-9]{3}){1,2}|[A-Z]?[0-9]{6,10})"
)
MED_NPI_CUED_RE = compile_re2(r"(?i:\bNPI\s*[:#-]?\s*([12][0-9]{9}))")
MED_NPI_BARE_RE = compile_re2(r"([12][0-9]{9})")
MED_NPI_CTX_RE = compile_re2(r"(?i:\b(?:npi|clinician|physician|provider|attending|dr\.?|md|do)\b)")
PHN_NANP_RE = compile_re2(
    r"(?:\+1[\s.-]?|1-)?(?:\([2-9][0-9]{2}\)\s*[2-9][0-9]{2}[\s.-]?[0-9]{4}|"
    r"[2-9][0-9]{2}[\s.-][2-9][0-9]{2}[\s.-][0-9]{4})(?:\s*(?:ext\.?|x)\s*[0-9]{1,5})?"
)
PHN_CUED10_RE = compile_re2(
    r"(?i:\b(?:(?:cell|mobile)(?:\s+(?:phone|no\.?|number|#))?|phone|tel(?:ephone)?|callback)\s*(?:no\.?|number|is)?\s*[:=#-]?\s*)([2-9][0-9]{2}[2-9][0-9]{6})"
)
DOB_ISO_RE = compile_re2(r"((?:19|20)[0-9]{2})-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])")
DOB_SLASH_RE = compile_re2(r"(0?[1-9]|1[0-2])[/-](0?[1-9]|[12][0-9]|3[01])[/-]((?:19|20)[0-9]{2})")
DOB_SHORT_RE = compile_re2(r"(0?[1-9]|1[0-2])/(0?[1-9]|[12][0-9]|3[01])/([0-9]{2})")
DOB_DMY_RE = compile_re2(rf"\b([0-3]?[0-9])[\s-]+({_MON})[\s-]+((?:19|20)[0-9]{{2}})\b")
DOB_MDY_RE = compile_re2(rf"\b({_MON})\s+([0-3]?[0-9])(?:st|nd|rd|th)?,?\s+((?:19|20)[0-9]{{2}})\b")
_NL12 = r"(?:(?:\r\n|\r|\n|\f|\x0b)[ \t]*)+"
_NL02 = r"(?:(?:\r\n|\r|\n|\f|\x0b)[ \t]*)*"
_ROLE_NAME_OPT = r"(?:(?:'s|\x{2019}s)?[ \t]+(?i:(?:(?:full|legal|printed)[ \t]+)?name)\b)?"
_CUE_NL_SEP = (
    rf"[ \t]*(?:[:=|-][ \t]*\|?[ \t]*{_NL02}|,[ \t]*(?:{_NL12}|[ \t]+)|"
    rf"[ \t]*{_NL12}|[ \t]+)"
)
_NAME_LBL_PREFIX = (
    r"(?:(?i:\b(?:full|legal|printed|claimant|insured|policyholder|patient|driver|witness)"
    rf"[ \t]+)?(?i:\bname)[ \t]*[:=|][ \t]*\|?[ \t]*{_NL02}|"
    rf"(?i:\b(?:full|legal|printed)[ \t]+name)[ \t]*{_NL12}|"
    rf"(?:^|[\r\n\f\x0b|])[ \t]*(?i:name)[ \t]*{_NL12})"
)
_PER_ROLES_CORE = (
    r"(?i:\b(?:insured[ \t]+claimant|third-party[ \t]+driver|other[ \t]+driver|"
    r"treating[ \t]+physician|attending[ \t]+physician|field[ \t]+adjuster|desk[ \t]+adjuster|"
    r"claimant|insured|policyholder|driver|witness|patient|physician|clinician|adjuster|payee|"
    r"reported[ \t]+by|caller|husband|wife|spouse))"
)
PER_ROLE_RE = compile_re2(
    rf"(?:{_PER_ROLES_CORE}{_ROLE_NAME_OPT}{_CUE_NL_SEP}|{_NAME_LBL_PREFIX})"
    rf"({_NW}(?:[ \t]+(?:\p{{Lu}}\.|{_NW}|{_PT})){{0,2}}[ \t]+{_NW}"
    r"(?:,[ \t]*(?:Jr\.|Sr\.|II|III|MD|DO))?)"
)
PER_ALLCAPS_RE = compile_re2(
    r"(?:(?i:\b(?:insured[ \t]+claimant|claimant|insured|policyholder|patient|driver|witness|"
    rf"caller|payee|adjuster)){_ROLE_NAME_OPT}{_CUE_NL_SEP}|{_NAME_LBL_PREFIX})"
    r"([A-Z][A-Z'\x{2019}-]{1,20},?(?:\x20(?:[A-Z]\.|[A-Z][A-Z'\x{2019}-]{1,20})){1,2})\b"
)
PER_INV_RE = compile_re2(
    r"(?:(?i:\b(?:insured[ \t]+claimant|claimant|insured|policyholder|patient|driver|witness|"
    rf"caller|payee|adjuster)){_ROLE_NAME_OPT}{_CUE_NL_SEP}|{_NAME_LBL_PREFIX})"
    rf"({_NW},[ \t]+{_NW}(?:[ \t]+\p{{Lu}}\.)?)"
)
PER_TITLE_RE = compile_re2(
    rf"\b((?:Dr|Mr|Mrs|Ms|Mx)\.?[ \t]+(?:\p{{Lu}}\.[ \t]+)?{_NW}"
    rf"(?:[ \t]+\p{{Lu}}\.)?(?:[ \t]+{_NW})?)"
)
PER_MD_RE = compile_re2(rf"({_NW}(?:[ \t]+\p{{Lu}}\.)?[ \t]+{_NW},?[ \t]+(?:MD|DO))\b")
PER_MID_RE = compile_re2(rf"({_NW}[ \t]+\p{{Lu}}\.[ \t]+{_NW})")
SSN_CUE_NEAR_RE = compile_re2(r"(?i:\b(?:ssn|tin|tax\s*id|social)\b)")
SMUGGLED_TAG_RE = compile_re2(
    r"\[\\*(?:PER|SSN|CLM|DOB|PHN|EMAIL|ADDR|BANK|MED)_[^\[\]\r\n]{1,120}\]"
)


def _fold_utf8_with_offsets(raw: bytes) -> tuple[bytes, list[int] | None, list[int] | None]:
    """Fold Unicode spaces, Cf format chars, Nd digits, and dashes while tracking UTF-8 offsets."""
    if raw.isascii():
        return raw, None, None
    text = raw.decode("utf-8", errors="strict")
    needs_fold = False
    for ch in text:
        if ord(ch) >= 128:
            cat = unicodedata.category(ch)
            if (
                cat in ("Cf", "Zs", "Nd")
                or ch in _UNICODE_HYPHENS
                or ch in _UNICODE_LINE_BREAKS
                or 0xFF01 <= ord(ch) <= 0xFF5E
            ):
                needs_fold = True
                break
    if not needs_fold:
        return raw, None, None

    norm_buf = bytearray()
    b2start: list[int] = []
    b2end: list[int] = []
    orig_pos = 0
    for ch in text:
        ch_bytes = ch.encode("utf-8")
        orig_next = orig_pos + len(ch_bytes)
        if ord(ch) < 128:
            norm_buf.extend(ch_bytes)
            b2start.append(orig_pos)
            b2end.append(orig_next)
        elif 0xFF01 <= ord(ch) <= 0xFF5E:
            norm_buf.append(ord(ch) - 0xFEE0)
            b2start.append(orig_pos)
            b2end.append(orig_next)
        else:
            cat = unicodedata.category(ch)
            if cat == "Cf":
                pass
            elif cat == "Zs":
                norm_buf.append(0x20)
                b2start.append(orig_pos)
                b2end.append(orig_next)
            elif cat == "Nd":
                norm_buf.append(0x30 + unicodedata.digit(ch))
                b2start.append(orig_pos)
                b2end.append(orig_next)
            elif ch in _UNICODE_HYPHENS:
                norm_buf.append(0x2D)
                b2start.append(orig_pos)
                b2end.append(orig_next)
            elif ch in _UNICODE_LINE_BREAKS:
                norm_buf.append(0x0A)
                b2start.append(orig_pos)
                b2end.append(orig_next)
            else:
                norm_buf.extend(ch_bytes)
                for _ in range(len(ch_bytes)):
                    b2start.append(orig_pos)
                    b2end.append(orig_next)
        orig_pos = orig_next
    return bytes(norm_buf), b2start, b2end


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


def detect_candidates(raw: bytes) -> list[CandidateSpan]:
    norm_raw, b2start, b2end = _fold_utf8_with_offsets(raw)
    smuggled_spans = [m.span() for m in SMUGGLED_TAG_RE.finditer(norm_raw)]
    out: list[CandidateSpan] = []

    def add(cls: str, rule_id: str, s: int, e: int) -> None:
        if s < e:
            if any(s < sm_e and e > sm_s for sm_s, sm_e in smuggled_spans):
                return
            orig_s = b2start[s] if b2start is not None else s
            orig_e = b2end[e - 1] if b2end is not None else e
            if orig_s < orig_e:
                out.append(CandidateSpan(cls, rule_id, orig_s, orig_e))

    for rid, rx in (("ADDR_STREET", ADDR_STREET_RE), ("ADDR_POBOX", ADDR_POBOX_RE)):
        for m in rx.finditer(norm_raw):
            s, e = m.span()
            if unicode_word_bounded(norm_raw, s, e) and usps_state_zip_valid(
                m.group(1).decode("utf-8", "ignore"), m.group(2).decode()
            ):
                add("ADDR", rid, s, e)
    for m in ADDR_CUED_NOZIP_RE.finditer(norm_raw):
        add("ADDR", "ADDR_CUED_NOZIP", m.start(1), m.end(1))

    for rid, rx in (("EMAIL_STD", EMAIL_STD_RE), ("EMAIL_OCR", EMAIL_OCR_RE)):
        for m in rx.finditer(norm_raw):
            s, e = m.span()
            if unicode_word_bounded(norm_raw, s, e) and email_valid(
                norm_raw[s:e].decode("utf-8", "ignore")
            ):
                add("EMAIL", rid, s, e)

    for m in BANK_COMBO_RE.finditer(norm_raw):
        if unicode_word_bounded(norm_raw, m.start(2), m.end(2)) and aba_routing_valid(
            m.group(1).decode()
        ):
            add(
                "BANK",
                "BANK_COMBO",
                m.start(1) if b"payout" in m.group(0).lower() else m.start(),
                m.end(),
            )
    for m in BANK_ABA_RE.finditer(norm_raw):
        if unicode_word_bounded(norm_raw, m.start(1), m.end(1)) and aba_routing_valid(
            m.group(1).decode()
        ):
            add("BANK", "BANK_ABA", m.start(), m.end())
    for m in BANK_ACCT_RE.finditer(norm_raw):
        if unicode_word_bounded(norm_raw, m.start(1), m.end(1)):
            add(
                "BANK",
                "BANK_ACCT",
                m.start(1) if b"ending" in m.group(0).lower() else m.start(),
                m.end(),
            )

    for m in SSN_SEP_RE.finditer(norm_raw):
        s, e = m.span()
        cued = SSN_CUE_NEAR_RE.search(norm_raw[max(0, s - 36) : s]) is not None
        if _digit_bounded(norm_raw, s, e) and ssa_ssn_valid(
            m.group(1).decode(),
            m.group(2).decode(),
            m.group(3).decode(),
            separated=True,
            cued=cued,
        ):
            add("SSN", "SSN_SEP", s, e)
    for m in SSN_ALT_SEP_RE.finditer(norm_raw):
        s, e = m.span()
        cued = SSN_CUE_NEAR_RE.search(norm_raw[max(0, s - 36) : s]) is not None
        if (
            m.group(2) == m.group(4)
            and unicode_word_bounded(norm_raw, s, e)
            and (cued or (s == 0 or norm_raw[s - 1 : s] not in (b"_", b"/")))
            and ssa_ssn_valid(
                m.group(1).decode(),
                m.group(3).decode(),
                m.group(5).decode(),
                separated=True,
                cued=cued,
            )
        ):
            add("SSN", "SSN_SEP", s, e)
    for m in SSN_CUED_RE.finditer(norm_raw):
        s, e = m.start(1), m.end(3)
        if _digit_bounded(norm_raw, s, e) and ssa_ssn_valid(
            m.group(1).decode(),
            m.group(2).decode(),
            m.group(3).decode(),
            separated=(e - s) > 9,
            cued=True,
        ):
            add("SSN", "SSN_CUED", s, e)
    for rid, rx in (("SSN_LAST4", SSN_LAST4_RE), ("SSN_MASKED4", SSN_MASKED4_RE)):
        for m in rx.finditer(norm_raw):
            if m.group(1) != b"0000" and unicode_word_bounded(norm_raw, m.start(1), m.end(1)):
                s, e = m.span(1) if rid == "SSN_LAST4" else m.span()
                add("SSN", rid, s, e)

    for m in CLM_KEY_RE.finditer(norm_raw):
        s, e = m.span()
        if unicode_word_bounded(norm_raw, s, e) and claim_id_valid(norm_raw[s:e].decode()):
            add("CLM", "CLM_KEY", s, e)

    for m in MED_PREFIX_RE.finditer(norm_raw):
        s, e = m.span()
        if unicode_word_bounded(norm_raw, s, e):
            add("MED", "MED_PREFIX", s, e)
    for m in MED_CUED_RE.finditer(norm_raw):
        s, e = m.span(1)
        if unicode_word_bounded(norm_raw, s, e):
            add("MED", "MED_CUED", s, e)
    for m in MED_NPI_CUED_RE.finditer(norm_raw):
        if unicode_word_bounded(norm_raw, m.start(1), m.end(1)) and npi_luhn_valid(
            m.group(1).decode()
        ):
            add("MED", "MED_NPI_CUED", m.start(), m.end())
    for m in MED_NPI_BARE_RE.finditer(norm_raw):
        s, e = m.span(1)
        ctx_win = norm_raw[max(0, s - 48) : min(len(norm_raw), e + 32)]
        if (
            unicode_word_bounded(norm_raw, s, e)
            and npi_luhn_valid(m.group(1).decode())
            and MED_NPI_CTX_RE.search(ctx_win)
        ):
            add("MED", "MED_NPI_CTX", s, e)

    for m in PHN_NANP_RE.finditer(norm_raw):
        if nanp_phone_valid(norm_raw, m.start(), m.end()):
            add("PHN", "PHN_NANP", m.start(), m.end())
    for m in PHN_CUED10_RE.finditer(norm_raw):
        if unicode_word_bounded(norm_raw, m.start(1), m.end(1)) and nanp_phone_valid(
            norm_raw, m.start(1), m.end(1)
        ):
            add("PHN", "PHN_CUED10", m.start(1), m.end(1))

    for m in DOB_ISO_RE.finditer(norm_raw):
        s, e = m.span()
        if (
            unicode_word_bounded(norm_raw, s, e)
            and calendar_date_valid(int(m.group(1)), int(m.group(2)), int(m.group(3)))
            and dob_context_valid(norm_raw, s, e)
        ):
            add("DOB", "DOB_ISO", s, e)
    for m in DOB_SLASH_RE.finditer(norm_raw):
        s, e = m.span()
        if (
            unicode_word_bounded(norm_raw, s, e)
            and calendar_date_valid(int(m.group(3)), int(m.group(1)), int(m.group(2)))
            and dob_context_valid(norm_raw, s, e)
        ):
            add("DOB", "DOB_SLASH", s, e)
    pivot_yr2 = max(26, dt.date.today().year % 100)
    for m in DOB_SHORT_RE.finditer(norm_raw):
        s, e = m.span()
        yr2 = int(m.group(3))
        full_y = 2000 + yr2 if yr2 <= pivot_yr2 else 1900 + yr2
        if (
            unicode_word_bounded(norm_raw, s, e)
            and calendar_date_valid(full_y, int(m.group(1)), int(m.group(2)))
            and dob_context_valid(norm_raw, s, e)
        ):
            add("DOB", "DOB_SHORT", s, e)
    for rid, rx, m_idx, d_idx in (("DOB_DMY", DOB_DMY_RE, 2, 1), ("DOB_MDY", DOB_MDY_RE, 1, 2)):
        for m in rx.finditer(norm_raw):
            mo_opt = parse_month_token(m.group(m_idx).decode())
            if (
                mo_opt
                and calendar_date_valid(int(m.group(3)), mo_opt, int(m.group(d_idx)))
                and dob_context_valid(norm_raw, m.start(), m.end())
            ):
                add("DOB", rid, m.start(), m.end())

    def _resolve_per_end(rid: str, start: int, end: int) -> int | None:
        seg = norm_raw[start:end]
        tok_spans: list[tuple[int, int]] = [
            (start + int(tm.start()), start + int(tm.end())) for tm in _PER_TOKEN_RE.finditer(seg)
        ]
        if len(tok_spans) < 2:
            return None
        max_k = len(tok_spans)
        min_keep = 3 if rid == "PER_TITLE" else 2
        if rid != "PER_MD":
            while max_k > 2:
                ts, te = tok_spans[max_k - 1]
                w_low = norm_raw[ts:te].decode("utf-8", errors="ignore").strip(".,:").lower()
                tail_after = norm_raw[te : min(len(norm_raw), te + 28)]
                has_colon = _PER_FOLLOWING_COLON_RE.search(tail_after) is not None
                if (
                    norm_raw[te : te + 1] == b":"
                    or (
                        has_colon
                        and (w_low in _PER_FIELD_TERMINATORS or w_low in _PER_COLON_QUALIFIERS)
                    )
                    or (max_k > min_keep and w_low in _PER_FIELD_TERMINATORS)
                ):
                    max_k -= 1
                else:
                    break
        for k in range(max_k, 1, -1):
            cand_e = tok_spans[k - 1][1]
            if k < len(tok_spans) and norm_raw[cand_e - 1 : cand_e] == b",":
                cand_e -= 1
            if cand_e <= start:
                continue
            surf = norm_raw[start:cand_e].decode("utf-8", errors="ignore")
            if unicode_word_bounded(norm_raw, start, cand_e) and person_name_valid(surf):
                return cand_e
        return None

    anchored_names: set[bytes] = set()
    for rid, rx, grp in (
        ("PER_ROLE", PER_ROLE_RE, 1),
        ("PER_ALLCAPS", PER_ALLCAPS_RE, 1),
        ("PER_INV", PER_INV_RE, 1),
        ("PER_TITLE", PER_TITLE_RE, 1),
        ("PER_MD", PER_MD_RE, 1),
        ("PER_MID", PER_MID_RE, 1),
    ):
        for m in rx.finditer(norm_raw):
            s, e = m.span(grp)
            resolved_e = _resolve_per_end(rid, s, e)
            if resolved_e is not None:
                add("PER", rid, s, resolved_e)
                anchored_names.add(norm_raw[s:resolved_e])
    for name_bytes in sorted(anchored_names):
        esc_pat = re2.escape(name_bytes.decode("utf-8"))
        for m in compile_re2(esc_pat).finditer(norm_raw):
            if unicode_word_bounded(norm_raw, m.start(), m.end()):
                add("PER", "PER_COREF", m.start(), m.end())

    return out
