"""Deterministic checksum, calendar, SSA/ITIN, USPS state/ZIP, and DOB cue validators."""

from __future__ import annotations

import calendar
import datetime as dt

from pii_proxy.engine.types import compile_re2

_ITIN_GROUPS: frozenset[int] = frozenset(
    {*range(50, 66), *range(70, 89), *range(90, 93), *range(94, 100)}
)

_USPS_ZIP3_RANGES: dict[str, tuple[tuple[int, int], ...]] = {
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

_US_STATE_NAMES: dict[str, str] = {
    "alabama": "AL",
    "alaska": "AK",
    "arizona": "AZ",
    "arkansas": "AR",
    "california": "CA",
    "colorado": "CO",
    "connecticut": "CT",
    "delaware": "DE",
    "district of columbia": "DC",
    "florida": "FL",
    "georgia": "GA",
    "hawaii": "HI",
    "idaho": "ID",
    "illinois": "IL",
    "indiana": "IN",
    "iowa": "IA",
    "kansas": "KS",
    "kentucky": "KY",
    "louisiana": "LA",
    "maine": "ME",
    "maryland": "MD",
    "massachusetts": "MA",
    "michigan": "MI",
    "minnesota": "MN",
    "mississippi": "MS",
    "missouri": "MO",
    "montana": "MT",
    "nebraska": "NE",
    "nevada": "NV",
    "new hampshire": "NH",
    "new jersey": "NJ",
    "new mexico": "NM",
    "new york": "NY",
    "north carolina": "NC",
    "north dakota": "ND",
    "ohio": "OH",
    "oklahoma": "OK",
    "oregon": "OR",
    "pennsylvania": "PA",
    "puerto rico": "PR",
    "rhode island": "RI",
    "south carolina": "SC",
    "south dakota": "SD",
    "tennessee": "TN",
    "texas": "TX",
    "utah": "UT",
    "vermont": "VT",
    "virginia": "VA",
    "washington": "WA",
    "west virginia": "WV",
    "wisconsin": "WI",
    "wyoming": "WY",
}

_MONTHS: dict[str, int] = {
    "jan": 1,
    "january": 1,
    "feb": 2,
    "february": 2,
    "mar": 3,
    "march": 3,
    "apr": 4,
    "april": 4,
    "may": 5,
    "jun": 6,
    "june": 6,
    "jul": 7,
    "july": 7,
    "aug": 8,
    "august": 8,
    "sep": 9,
    "sept": 9,
    "september": 9,
    "oct": 10,
    "october": 10,
    "nov": 11,
    "november": 11,
    "dec": 12,
    "december": 12,
}

_NON_DOB_BEFORE_RE = compile_re2(
    r"(?i:(?:loss|incident|inspection|accident|collision|report|filing|service|effective|"
    r"policy|repair|discharge|admission)\s+date|\bfnol\s+taken|\bDOL)\s*[:=#-]?\s*$"
)
_DOB_BEFORE_RE = compile_re2(
    r"(?i:\b(?:d\.?o\.?b\.?|date\s+of\s+birth|birth\s*date|born(?:\s+on)?|"
    r"patient\s+birth|insured\s+dob|claimant\s+dob))\b[^0-9]{0,28}$"
)
_DOB_AFTER_RE = compile_re2(r"^\s*(?:\(\s*(?i:d\.?o\.?b\.?|birth\s*date)\s*\))")


def aba_routing_valid(digits: str) -> bool:
    if len(digits) != 9 or not digits.isdigit() or digits == "000000000":
        return False
    fed = int(digits[:2])
    if not (1 <= fed <= 12 or 21 <= fed <= 32 or 61 <= fed <= 72 or fed == 80):
        return False
    d = [int(ch) for ch in digits]
    total = 3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5] + d[8])
    return total % 10 == 0


def npi_luhn_valid(digits: str) -> bool:
    if len(digits) != 10 or not digits.isdigit() or digits[0] not in ("1", "2"):
        return False
    payload = "80840" + digits[:9]
    total = 0
    for idx, ch in enumerate(reversed(payload)):
        val = int(ch)
        if idx % 2 == 0:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    check = (10 - (total % 10)) % 10
    return check == int(digits[9])


def normalize_ocr_digits(text: str) -> str:
    return text.translate(str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1"}))


def ssa_ssn_valid(
    area_raw: str, group_raw: str, serial_raw: str, *, separated: bool, cued: bool
) -> bool:
    area_s = normalize_ocr_digits(area_raw) if cued else area_raw
    group_s = normalize_ocr_digits(group_raw) if cued else group_raw
    serial_s = normalize_ocr_digits(serial_raw) if cued else serial_raw
    if not (area_s.isdigit() and group_s.isdigit() and serial_s.isdigit()):
        return False
    if len(area_s) != 3 or len(group_s) != 2 or len(serial_s) != 4:
        return False
    area, group, serial = int(area_s), int(group_s), int(serial_s)
    if area in (0, 666) or serial == 0:
        return False
    if area >= 900:
        return group in _ITIN_GROUPS and (separated or cued)
    if group == 0:
        return separated or cued
    return True


def usps_state_zip_valid(state: str, zip_code: str) -> bool:
    code = state.strip()
    resolved = (
        code.upper() if len(code) == 2 else _US_STATE_NAMES.get(" ".join(code.lower().split()), "")
    )
    ranges = _USPS_ZIP3_RANGES.get(resolved)
    if ranges is None:
        return False
    digits = zip_code[:5]
    if len(digits) != 5 or not digits.isdigit():
        return False
    prefix = int(digits[:3])
    return any(lo <= prefix <= hi for lo, hi in ranges)


def calendar_date_valid(year: int, month: int, day: int) -> bool:
    max_year = max(2026, dt.date.today().year)
    if not (1900 <= year <= max_year and 1 <= month <= 12):
        return False
    _, max_day = calendar.monthrange(year, month)
    return 1 <= day <= max_day


def parse_month_token(token: str) -> int | None:
    return _MONTHS.get(token.rstrip(".").lower())


def dob_context_valid(raw: bytes, start: int, end: int) -> bool:
    before = raw[max(0, start - 56) : start]
    after = raw[end : min(len(raw), end + 32)]
    if _NON_DOB_BEFORE_RE.search(before) is not None:
        return False
    if _DOB_BEFORE_RE.search(before) is not None:
        return True
    return _DOB_AFTER_RE.search(after) is not None
