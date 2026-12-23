"""SHA-256 counter-mode PRNG and 3-way disjoint synthetic PII pools (claims-pii-v1)."""

from __future__ import annotations

import hashlib
import unicodedata

from pii_proxy.corpus.types import PUBLIC_SEED_INT, PUBLIC_SEED_NAME


class Sha256CounterStream:
    """Deterministic SHA-256 counter-mode stream isolated by split."""

    def __init__(self, split: str, *, seed_int: int = PUBLIC_SEED_INT) -> None:
        self.split = split
        self.seed_int = seed_int
        self._counter = 0

    def next_u64(self) -> int:
        msg = f"{PUBLIC_SEED_NAME}:{self.seed_int}:{self.split}:{self._counter}".encode("ascii")
        self._counter += 1
        return int.from_bytes(hashlib.sha256(msg).digest()[:8], "big")

    def randbelow(self, upper: int) -> int:
        if upper <= 1:
            return 0
        return self.next_u64() % upper


_GIVEN_DEV = (
    "Camila",
    "Devon",
    "Emilio",
    "Freja",
    "Gideon",
    "Helena",
    "Ismael",
    "Jolene",
    "Kasper",
    "Linnea",
    "Malcolm",
    "Noemi",
)
_SURNAME_DEV = (
    "Alvarez",
    "Bergstrom",
    "Sorensen",
    "Montoya",
    "Dahl",
    "Kaczmarek",
    "Lombardi",
    "Nystrom",
    "Peralta",
    "Salonen",
    "Toscano",
    "Vestergaard",
)
_DIACRITIC_DEV = (
    ("Émilie", "Bélanger"),
    ("Tomáš", "Dvořák"),
    ("Inés", "Castañeda"),
    ("Sören", "Lindström"),
)

_GIVEN_HO = (
    "Adrian",
    "Beatriz",
    "Cedric",
    "Daniela",
    "Esteban",
    "Fabian",
    "Gabriela",
    "Hector",
    "Irene",
    "Julian",
    "Katarina",
    "Lorenzo",
    "Miriam",
    "Nicolas",
    "Octavia",
    "Paloma",
    "Quentin",
    "Rafael",
    "Sabrina",
    "Teodoro",
    "Valeria",
    "Xavier",
    "Yolanda",
    "Zora",
)
_SURNAME_HO = (
    "Ahlstrom",
    "Balan",
    "Cardenas",
    "Duchamp",
    "Eklund",
    "Ferreira",
    "Grantham",
    "Holmberg",
    "Ibarra",
    "Jankowski",
    "Kallio",
    "Larsson",
    "Mendoza",
    "Norberg",
    "Ocampo",
    "Palomino",
    "Quintero",
    "Rosenberg",
    "Santoro",
    "Thornton",
    "Ullman",
    "Valverde",
    "Walczak",
    "Ybarra",
)
_DIACRITIC_HO = (
    ("Søren", "Åström"),
    ("Éloïse", "Châtelet"),
    ("Iñigo", "Peñalver"),
    ("Łukasz", "Żółtowski"),
    ("Mónica", "Villaseñor"),
    ("Andréa", "Lévesque"),
    ("Jürgen", "Köhler"),
    ("Zoë", "Björkman"),
)

_MID_INITIALS = tuple("ABCDEFGHJKLMNPQRSTVW")
_MONTH_ABBR = ("Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec")

_CITIES_DEV = (
    ("Des Moines", "IA", "50309"),
    ("Indianapolis", "IN", "46204"),
    ("Omaha", "NE", "68102"),
)
_STREETS_DEV = ("Grand Ave", "Meridian St", "Farnam Rd", "Locust Blvd", "Capitol Way")

_CITIES_HO = (
    ("Chicago", "IL", "60611"),
    ("Minneapolis", "MN", "55401"),
    ("Columbus", "OH", "43215"),
    ("Denver", "CO", "80202"),
    ("Seattle", "WA", "98101"),
    ("Portland", "OR", "97204"),
    ("Salt Lake City", "UT", "84101"),
)
_STREETS_HO = (
    "Wacker Dr",
    "Hennepin Ave",
    "High St",
    "Larimer St",
    "Pike Blvd",
    "Burnside Rd",
    "Dearborn Pkwy",
    "Nicollet Ln",
)


def compute_aba_9(prefix8: str) -> str:
    d = [int(ch) for ch in prefix8]
    rem = (3 * (d[0] + d[3] + d[6]) + 7 * (d[1] + d[4] + d[7]) + (d[2] + d[5])) % 10
    return prefix8 + str((10 - rem) % 10)


def compute_npi_10(prefix9: str) -> str:
    payload = "80840" + prefix9
    total = 0
    for idx, ch in enumerate(reversed(payload)):
        val = int(ch)
        if idx % 2 == 0:
            val *= 2
            if val > 9:
                val -= 9
        total += val
    return prefix9 + str((10 - (total % 10)) % 10)


def make_person(
    split: str, slot: int, *, diacritic: bool = False, nfd: bool = False
) -> tuple[str, str, str]:
    """Return (full_name, surname_ascii, canonical_pool_key) strictly disjoint by split."""
    mid = _MID_INITIALS[slot % len(_MID_INITIALS)]
    if diacritic:
        pairs = _DIACRITIC_DEV if split == "development" else _DIACRITIC_HO
        given, surname = pairs[slot % len(pairs)]
        full = f"{given} {mid}. {surname}"
        full = unicodedata.normalize("NFD" if nfd else "NFC", full)
        ascii_sur = "".join(
            ch for ch in unicodedata.normalize("NFKD", surname) if ch.isascii() and ch.isalpha()
        ).lower()
        return full, ascii_sur or "astrom", unicodedata.normalize("NFKC", full).casefold()

    givens = _GIVEN_DEV if split == "development" else _GIVEN_HO
    surnames = _SURNAME_DEV if split == "development" else _SURNAME_HO
    given = givens[slot % len(givens)]
    surname = surnames[(slot // len(givens) + slot) % len(surnames)]
    full = f"{given} {mid}. {surname}"
    return full, surname.lower(), full.casefold()


def make_ssn(
    split: str, idx: int, *, ocr_wrap: bool = False, ocr_char: bool = False
) -> tuple[str, str]:
    if split == "development":
        area = 210 + (idx % 85)
        grp = 10 + ((idx * 3) % 80)
        ser = 1100 + idx
    else:
        area = 301 + (idx % 75) if idx % 2 == 0 else 601 + (idx % 45)
        grp = 12 + ((idx * 5) % 82)
        ser = 2100 + idx
    canon = f"{area:03d}-{grp:02d}-{ser:04d}"
    area_s = (
        f"{area:03d}".replace("0", "O", 1) if ocr_char and "0" in f"{area:03d}" else f"{area:03d}"
    )
    if ocr_wrap:
        return f"{area_s}-{grp:02d}-\n{ser:04d}", canon
    return f"{area_s}-{grp:02d}-{ser:04d}", canon


def make_claim_id(split: str, idx: int, *, ocr_noise: bool = False) -> tuple[str, str]:
    if split == "development":
        yr = 2024 + (idx % 2)
        num = 10100 + idx
        raw = f"WGM-CLM-{yr}-{num:05d}" if idx % 3 != 2 else f"POL-DV-{num:05d}"
    else:
        yr = 2025 + (idx % 2)
        num = 30100 + idx
        raw = f"WGM-CLM-{yr}-{num:05d}" if idx % 4 != 3 else f"POL-HO-{num:05d}"
    canon = raw
    if ocr_noise and raw.startswith("WGM-CLM-"):
        raw = raw.replace("202", "2O2", 1)
    return raw, canon


def make_dob(split: str, idx: int, *, fmt: int = 0) -> tuple[str, str]:
    yr = (1954 + (idx % 14)) if split == "development" else (1980 + (idx % 23))
    mo = 1 + (idx % 12)
    dy = 1 + ((idx * 7) % 28)
    canon = f"{yr:04d}-{mo:02d}-{dy:02d}"
    if fmt == 1:
        return f"{mo:02d}/{dy:02d}/{yr:04d}", canon
    if fmt == 2:
        return f"{dy:02d} {_MONTH_ABBR[mo - 1]} {yr:04d}", canon
    return canon, canon


def make_phone(split: str, idx: int, *, dotted: bool = False) -> tuple[str, str]:
    npa = (
        (608 if idx % 2 == 0 else 262) if split == "development" else (312, 612, 314, 515)[idx % 4]
    )
    nxx = 210 + (idx % 70)
    line = 1000 + idx
    canon = f"{npa}{nxx:03d}{line:04d}"
    if dotted:
        return f"{npa}.{nxx:03d}.{line:04d}", canon
    return f"({npa}) {nxx:03d}-{line:04d}", canon


def make_email(
    split: str, idx: int, surname_slug: str, *, ocr_space: bool = False
) -> tuple[str, str]:
    dom = "dev-intake.invalid" if split == "development" else "heldout-mutual.invalid"
    local = f"{surname_slug}.{100 + idx}"
    canon = f"{local}@{dom}"
    if ocr_space:
        return f"{local} @{dom}", canon
    return canon, canon


def make_address(split: str, idx: int, *, embed_name: str | None = None) -> tuple[str, str]:
    cities = _CITIES_DEV if split == "development" else _CITIES_HO
    streets = _STREETS_DEV if split == "development" else _STREETS_HO
    city, st, zip5 = cities[idx % len(cities)]
    num = 110 + idx * 3
    street = f"{embed_name} Ave" if embed_name else streets[idx % len(streets)]
    unit = f", Apt {(idx % 9) + 1}B" if idx % 3 == 0 else ""
    surf = f"{num} {street}{unit}, {city}, {st} {zip5}"
    return surf, surf.casefold()


def make_bank(split: str, idx: int) -> tuple[str, str]:
    if split == "development":
        aba = compute_aba_9(f"0710{1000 + idx:04d}")
        acct = f"{2200100000 + idx}"
    else:
        fed = ("0410", "0810", "1020")[idx % 3]
        aba = compute_aba_9(f"{fed}{3000 + idx:04d}")
        acct = f"{5500200000 + idx}"
    surf = f"ABA {aba} / Acct {acct}"
    return surf, f"{aba}:{acct}"


def make_med(split: str, idx: int, *, use_npi: bool = False) -> tuple[str, str]:
    if use_npi:
        lead = "12" if split == "development" else "16"
        npi = compute_npi_10(f"{lead}{1000000 + idx:07d}")
        return f"NPI {npi}", f"NPI:{npi}"
    base = (3100000 + idx) if split == "development" else (6100000 + idx)
    prefix = "ENC" if idx % 4 == 3 else "MRN"
    surf = f"{prefix}-{base}"
    return surf, surf
