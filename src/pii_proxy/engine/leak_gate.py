"""Dual-layer fail-closed outbound leak gate (ADR 003 / D3)."""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping

from pii_proxy.engine.escape import TOKEN_LIKE_RE
from pii_proxy.engine.patterns import (
    ADDR_POBOX_RE,
    ADDR_STREET_RE,
    BANK_ACCT_RE,
    CLM_KEY_RE,
    DOB_DMY_RE,
    DOB_ISO_RE,
    DOB_MDY_RE,
    DOB_SLASH_RE,
    MED_CUED_RE,
    MED_PREFIX_RE,
    PER_INV_RE,
    PER_MD_RE,
    PER_MID_RE,
    PER_ROLE_RE,
    PER_TITLE_RE,
    PHN_NANP_RE,
    SSN_LAST4_RE,
    SSN_MASKED4_RE,
    unicode_word_bounded,
)
from pii_proxy.engine.span_validators import (
    claim_id_valid,
    email_valid,
    nanp_phone_valid,
    person_name_valid,
)
from pii_proxy.engine.types import LeakGateBlocked, LeakGateVerdict, compile_re2
from pii_proxy.engine.validators import (
    aba_routing_valid,
    calendar_date_valid,
    dob_context_valid,
    normalize_ocr_digits,
    npi_luhn_valid,
    parse_month_token,
    ssa_ssn_valid,
    usps_state_zip_valid,
)

_RES_SSN_WRAP_RE = compile_re2(
    r"([0-9OIl]{3})(?:-[ \t]*\r?\n[ \t]*([0-9OIl]{2})-[ \t]*([0-9OIl]{4})|"
    r"-[ \t]*([0-9OIl]{2})-[ \t]*\r?\n[ \t]*([0-9OIl]{4}))"
)
_RES_SSN_324_RE = compile_re2(r"([0-9OIl]{3})[- ]([0-9OIl]{2})[- ]([0-9OIl]{4})")
_RES_SSN_CUED9_RE = compile_re2(
    r"(?i:\b(?:SSN|TIN|tax\s*id|social\s*security)\s*[:=#-]?\s*)([0-9OIl]{9})\b"
)
_RES_EMAIL_RE = compile_re2(r"[A-Za-z0-9._%+-]{1,64}\s?@\s?[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)+")
_RES_9DIGIT_RE = compile_re2(r"\b([0-9]{9})\b")
_RES_10DIGIT_RE = compile_re2(r"\b([12][0-9]{9})\b")
_RES_ADDR_BROAD_RE = compile_re2(
    r"\b[0-9]{1,6}\s+[^,\r\n]{3,60},\s*(?:[^,\r\n]{2,32},\s*)?([A-Z]{2})\s+([0-9]{5}(?:-[0-9]{4})?)\b"
)
_DATE_YEAR_SCRUB_RE = compile_re2(
    r"\b((?:19|20)[0-9]{2})-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])\b|"
    r"\b(?:0?[1-9]|1[0-2])/(?:0?[1-9]|[12][0-9]|3[01])/((?:19|20)[0-9]{2})\b"
)
_CURRENCY_SCRUB_RE = compile_re2(r"\$[0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})?")
_NUMERIC_RUN_RE = compile_re2(r"[0-9]{4,}")
_CONTIG_DIGITS_RE = compile_re2(r"[0-9]{4,}")


def _blank_tokens(masked_bytes: bytes) -> bytes:
    buf = bytearray(masked_bytes)
    for m in TOKEN_LIKE_RE.finditer(masked_bytes):
        s, e = m.span()
        buf[s:e] = b" " * (e - s)
    return bytes(buf)


def _sensitive_digit_windows(cls: str, surface: bytes) -> set[str]:
    joined = surface.replace(b"-\r\n", b"-").replace(b"-\n", b"-")
    norm = normalize_ocr_digits(joined.decode("utf-8", errors="ignore"))
    blocks = [m.group(0).decode("ascii") for m in _CONTIG_DIGITS_RE.finditer(norm.encode("utf-8"))]
    filtered: list[str] = []
    for blk in blocks:
        if cls in ("CLM", "MED") and len(blk) == 4 and 1990 <= int(blk) <= 2035:
            continue
        filtered.append(blk)
    windows: set[str] = set()
    for run in filtered:
        windows.add(run[-4:])
        for idx in range(len(run) - 3):
            win = run[idx : idx + 4]
            if win.count("0") < 3:
                windows.add(win)
    return windows


def _check_vault_canaries(unmasked: bytes, vault: Mapping[str, bytes]) -> tuple[int, int]:
    unmasked_str = unicodedata.normalize("NFKC", unmasked.decode("utf-8", errors="ignore"))
    folded = unmasked_str.casefold()
    joined_unmasked = unmasked.replace(b"-\r\n", b"-").replace(b"-\n", b"-")
    scrubbed = _CURRENCY_SCRUB_RE.sub(
        b"        ", _DATE_YEAR_SCRUB_RE.sub(b"          ", joined_unmasked)
    )
    num_runs: list[tuple[int, int, str]] = [
        (m.start(), m.end(), m.group(0).decode("ascii")) for m in _NUMERIC_RUN_RE.finditer(scrubbed)
    ]

    canaries = 0
    digit_checks = 0
    for token, surface in vault.items():
        cls = token[1:].split("_", 1)[0]
        canaries += 1
        if len(surface) >= 3:
            idx = unmasked.find(surface)
            if idx >= 0:
                raise LeakGateBlocked(
                    triggered_gate="vault_canary_check",
                    entity_class=cls,
                    residual_rule_id="CANARY_EXACT_UTF8",
                    masked_byte_offset=(idx, idx + len(surface)),
                )
        surf_norm = unicodedata.normalize("NFKC", surface.decode("utf-8", "ignore")).casefold()
        if cls in ("PER", "EMAIL", "ADDR") and len(surf_norm) >= 4 and surf_norm in folded:
            pos = folded.find(surf_norm)
            raise LeakGateBlocked(
                triggered_gate="vault_canary_check",
                entity_class=cls,
                residual_rule_id="CANARY_NFKC_FOLD",
                masked_byte_offset=(pos, pos + len(surf_norm)),
            )
        if cls in ("SSN", "BANK", "PHN", "CLM", "MED"):
            for win in sorted(_sensitive_digit_windows(cls, surface)):
                digit_checks += 1
                for r_start, r_end, r_digits in num_runs:
                    if len(r_digits) >= 4 and win in r_digits:
                        raise LeakGateBlocked(
                            triggered_gate="vault_canary_check",
                            entity_class=cls,
                            residual_rule_id="CANARY_DIGIT_SPAN_GE4",
                            masked_byte_offset=(r_start, r_end),
                        )
    return canaries, digit_checks


def leak_gate(masked_bytes: bytes, vault: Mapping[str, bytes]) -> LeakGateVerdict:
    """Verify zero vaulted canaries and zero residual PII spans remain in masked_bytes."""
    unmasked = _blank_tokens(masked_bytes)
    canaries, digit_checks = _check_vault_canaries(unmasked, vault)

    def block(cls: str, rule_id: str, s: int, e: int) -> None:
        raise LeakGateBlocked(
            triggered_gate="secondary_residual_sweep",
            entity_class=cls,
            residual_rule_id=rule_id,
            masked_byte_offset=(s, e),
        )

    for m in _RES_SSN_WRAP_RE.finditer(unmasked):
        g2 = m.group(2) or m.group(4)
        g3 = m.group(3) or m.group(5)
        if ssa_ssn_valid(m.group(1).decode(), g2.decode(), g3.decode(), separated=True, cued=True):
            block("SSN", "RES_SSN_3_2_4_WRAP", m.start(), m.end())
    for m in _RES_SSN_324_RE.finditer(unmasked):
        if ssa_ssn_valid(
            m.group(1).decode(), m.group(2).decode(), m.group(3).decode(), separated=True, cued=True
        ):
            block("SSN", "RES_SSN_3_2_4", m.start(), m.end())
    for rx, rid in (
        (_RES_SSN_CUED9_RE, "RES_SSN_CUED9"),
        (SSN_LAST4_RE, "RES_SSN_LAST4"),
        (SSN_MASKED4_RE, "RES_SSN_MASKED4"),
    ):
        m = rx.search(unmasked)
        if m is not None:
            block("SSN", rid, m.start(), m.end())

    for m in _RES_EMAIL_RE.finditer(unmasked):
        if unicode_word_bounded(unmasked, m.start(), m.end()) and email_valid(
            unmasked[m.start() : m.end()].decode("utf-8", "ignore")
        ):
            block("EMAIL", "RES_EMAIL_AT", m.start(), m.end())

    for m in _RES_9DIGIT_RE.finditer(unmasked):
        if aba_routing_valid(m.group(1).decode()):
            block("BANK", "RES_BANK_ABA_MOD10", m.start(), m.end())
    m_acct = BANK_ACCT_RE.search(unmasked)
    if m_acct is not None:
        block("BANK", "RES_BANK_ACCT_CUED", m_acct.start(), m_acct.end())

    for m in CLM_KEY_RE.finditer(unmasked):
        if unicode_word_bounded(unmasked, m.start(), m.end()) and claim_id_valid(
            unmasked[m.start() : m.end()].decode()
        ):
            block("CLM", "RES_CLM_KEY", m.start(), m.end())

    for rx, rid in ((MED_PREFIX_RE, "RES_MED_PREFIX"), (MED_CUED_RE, "RES_MED_CUED")):
        m = rx.search(unmasked)
        if m is not None:
            block("MED", rid, m.start(), m.end())
    for m in _RES_10DIGIT_RE.finditer(unmasked):
        if npi_luhn_valid(m.group(1).decode()):
            block("MED", "RES_MED_NPI_LUHN", m.start(), m.end())

    for m in PHN_NANP_RE.finditer(unmasked):
        if nanp_phone_valid(unmasked, m.start(), m.end()):
            block("PHN", "RES_PHN_NANP", m.start(), m.end())

    for m in DOB_ISO_RE.finditer(unmasked):
        if calendar_date_valid(
            int(m.group(1)), int(m.group(2)), int(m.group(3))
        ) and dob_context_valid(unmasked, m.start(), m.end()):
            block("DOB", "RES_DOB_ISO", m.start(), m.end())
    for m in DOB_SLASH_RE.finditer(unmasked):
        if calendar_date_valid(
            int(m.group(3)), int(m.group(1)), int(m.group(2))
        ) and dob_context_valid(unmasked, m.start(), m.end()):
            block("DOB", "RES_DOB_SLASH", m.start(), m.end())
    for rx, m_i, d_i in ((DOB_DMY_RE, 2, 1), (DOB_MDY_RE, 1, 2)):
        for m in rx.finditer(unmasked):
            mo_opt = parse_month_token(m.group(m_i).decode())
            if (
                mo_opt
                and calendar_date_valid(int(m.group(3)), mo_opt, int(m.group(d_i)))
                and dob_context_valid(unmasked, m.start(), m.end())
            ):
                block("DOB", "RES_DOB_WRITTEN", m.start(), m.end())

    for rx in (ADDR_STREET_RE, ADDR_POBOX_RE, _RES_ADDR_BROAD_RE):
        for m in rx.finditer(unmasked):
            if usps_state_zip_valid(m.group(1).decode(), m.group(2).decode()):
                block("ADDR", "RES_ADDR_USPS_ZIP", m.start(), m.end())

    for rx in (PER_ROLE_RE, PER_INV_RE, PER_TITLE_RE, PER_MD_RE, PER_MID_RE):
        for m in rx.finditer(unmasked):
            s, e = m.span(1)
            if unicode_word_bounded(unmasked, s, e) and person_name_valid(
                unmasked[s:e].decode("utf-8", "ignore")
            ):
                block("PER", "RES_PER_ANCHORED", s, e)

    return LeakGateVerdict(
        passed=True,
        vault_canaries_checked=canaries,
        digit_substrings_checked=digit_checks,
        residual_rules_checked=16,
    )
