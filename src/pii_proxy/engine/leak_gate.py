"""Fail-closed outbound leak gate using vault canaries + standalone RE2 lexical scanner (D3).

Shares zero compiled patterns with `pii_proxy.engine.patterns` and uses linear-time
`google-re2` (`max_mem` bounded, zero backtracking) throughout. Only exact unescaped
vault placeholders (`[TYPE_NN]` present in `vault`) are blanked before scanning so
escaped placeholder-shaped literals (`[\\SSN_384009182]`, `[CLM_WGM-CLM-...]`) are
inspected as user text after independent NFKC / Unicode space & digit folding.
"""

from __future__ import annotations

import unicodedata
from collections.abc import Mapping
from typing import Any

import re2

from pii_proxy.engine.lexical_scan import LEXICAL_SWEEP_RULES
from pii_proxy.engine.types import LeakGateBlocked, LeakGateVerdict


def _gate_re2_bytes(pattern: bytes) -> Any:
    opts = re2.Options()
    opts.max_mem = 4 * 1024 * 1024
    opts.log_errors = False
    return re2.compile(pattern, opts)


def _gate_re2_str(pattern: str) -> Any:
    opts = re2.Options()
    opts.max_mem = 4 * 1024 * 1024
    opts.log_errors = False
    return re2.compile(pattern, opts)


_OCR_DIGITS = str.maketrans({"O": "0", "o": "0", "I": "1", "l": "1"})
_DASH_VARIANTS = frozenset(
    {"\u2010", "\u2011", "\u2012", "\u2013", "\u2014", "\u2212", "\ufe63", "\uff0d"}
)
_DATE_SCRUB_RE = _gate_re2_bytes(
    rb"(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])|"
    rb"(?:0?[1-9]|1[0-2])[/-](?:0?[1-9]|[12][0-9]|3[01])[/-](?:19|20)[0-9]{2}"
)
_CURRENCY_SCRUB_RE = _gate_re2_bytes(rb"\$[0-9]{1,3}(?:,[0-9]{3})*(?:\.[0-9]{2})?")
_NUMERIC_RUN_RE = _gate_re2_bytes(rb"[0-9]{4,}")
_CONTIG_STR_DIGITS_RE = _gate_re2_str(r"[0-9]{4,}")


def _scrub_dates_and_currency(raw: bytes) -> bytes:
    buf = bytearray(raw)
    for m in _DATE_SCRUB_RE.finditer(raw):
        s, e = m.span()
        if (s == 0 or not (48 <= raw[s - 1] <= 57)) and (e >= len(raw) or not (48 <= raw[e] <= 57)):
            buf[s:e] = b" " * (e - s)
    cur_in = bytes(buf)
    for m in _CURRENCY_SCRUB_RE.finditer(cur_in):
        s, e = m.span()
        buf[s:e] = b" " * (e - s)
    return bytes(buf)


def _normalize_gate_text(raw_text: str) -> str:
    """Fold NFKC, drop Cf format characters, and normalize Zs spaces, Nd digits, and dashes."""
    if raw_text.isascii():
        return raw_text
    cleaned = "".join(ch for ch in raw_text if unicodedata.category(ch) != "Cf")
    nfkc = unicodedata.normalize("NFKC", cleaned)
    out: list[str] = []
    for ch in nfkc:
        if ord(ch) < 128:
            out.append(ch)
            continue
        cat = unicodedata.category(ch)
        if cat == "Zs":
            out.append(" ")
        elif cat == "Nd":
            out.append(str(unicodedata.digit(ch)))
        elif ch in _DASH_VARIANTS:
            out.append("-")
        elif ch in ("\u0085", "\u2028", "\u2029"):
            out.append("\n")
        else:
            out.append(ch)
    return "".join(out)


def blank_exact_vault_tokens(masked_bytes: bytes, vault: Mapping[str, bytes]) -> bytes:
    """Blank ONLY exact unescaped vault tokens present in `vault`.

    Escaped literals such as `[\\SSN_384009182]` begin with `[\\` and are NOT in `vault`,
    so their payload remains visible to both the canary check and lexical sweep.
    """
    if not vault:
        return masked_bytes
    buf = bytearray(masked_bytes)
    for token in sorted(vault, key=len, reverse=True):
        if not (token.startswith("[") and token.endswith("]") and not token.startswith("[\\")):
            continue
        tok_b = token.encode("ascii")
        tlen = len(tok_b)
        pos = 0
        while True:
            idx = buf.find(tok_b, pos)
            if idx < 0:
                break
            buf[idx : idx + tlen] = b" " * tlen
            pos = idx + tlen
    return bytes(buf)


def _sensitive_digit_windows(cls: str, surface: bytes) -> set[str]:
    joined = surface.replace(b"-\r\n", b"-").replace(b"-\n", b"-")
    norm = _normalize_gate_text(joined.decode("utf-8", errors="ignore")).translate(_OCR_DIGITS)
    blocks = [m.group(0) for m in _CONTIG_STR_DIGITS_RE.finditer(norm)]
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


def _check_vault_canaries(
    unmasked: bytes, normalized_text: str, vault: Mapping[str, bytes]
) -> tuple[int, int]:
    folded = normalized_text.casefold()
    joined_unmasked = normalized_text.encode("utf-8").replace(b"-\r\n", b"-").replace(b"-\n", b"-")
    scrubbed = _scrub_dates_and_currency(joined_unmasked)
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
        surf_norm = _normalize_gate_text(surface.decode("utf-8", "ignore")).casefold()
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
    """Verify zero vaulted canaries and zero lexical/structural PII hits remain."""
    unmasked = blank_exact_vault_tokens(masked_bytes, vault)
    raw_unmasked_text = unmasked.decode("utf-8", errors="ignore")
    normalized_text = _normalize_gate_text(raw_unmasked_text)
    canaries, digit_checks = _check_vault_canaries(unmasked, normalized_text, vault)

    for entity_cls, scanner_fn in LEXICAL_SWEEP_RULES:
        hit = scanner_fn(normalized_text)
        if hit is not None:
            rule_id, s_byte, e_byte = hit
            raise LeakGateBlocked(
                triggered_gate="secondary_residual_sweep",
                entity_class=entity_cls,
                residual_rule_id=rule_id,
                masked_byte_offset=(s_byte, e_byte),
            )

    return LeakGateVerdict(
        passed=True,
        vault_canaries_checked=canaries,
        digit_substrings_checked=digit_checks,
        residual_rules_checked=len(LEXICAL_SWEEP_RULES),
    )
