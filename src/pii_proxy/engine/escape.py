"""Bijective [TYPE_NN] <-> [\\TYPE_NN] literal-bracket escaping over UTF-8 bytes (ADR 002 / D2)."""

from __future__ import annotations

from pii_proxy.engine.types import ENTITY_CLASSES, compile_re2

_CLASS_ALT = "|".join(ENTITY_CLASSES)

# Matches both closed [(\*)TYPE_DIGITS] and dangling [(\*)TYPE_DIGITS so that
# escape_literals + restore_outbound form an unconditional bijection over all UTF-8 byte strings.
TOKEN_LIKE_RE = compile_re2(rf"\[(\\*)({_CLASS_ALT})_([0-9]+)(\])?")


def escape_literals(raw_segment: bytes) -> bytes:
    """Insert one backslash after '[' on any literal placeholder-shaped substring."""
    if b"[" not in raw_segment:
        return raw_segment
    out = bytearray()
    cursor = 0
    for match in TOKEN_LIKE_RE.finditer(raw_segment):
        start, end = match.span()
        out.extend(raw_segment[cursor:start])
        slashes: bytes = match.group(1)
        cls_bytes: bytes = match.group(2)
        digits: bytes = match.group(3)
        closing: bytes | None = match.group(4)
        out.extend(b"[\\")
        out.extend(slashes)
        out.extend(cls_bytes)
        out.extend(b"_")
        out.extend(digits)
        if closing is not None:
            out.extend(closing)
        cursor = end
    out.extend(raw_segment[cursor:])
    return bytes(out)
