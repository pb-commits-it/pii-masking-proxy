"""Single-pass fail-closed outbound placeholder restoration and SHA-256 round-trip check."""

from __future__ import annotations

import hashlib
from collections.abc import Mapping

from pii_proxy.engine.escape import TOKEN_LIKE_RE
from pii_proxy.engine.types import RestorationError


def restore_outbound_with_count(
    outbound_bytes: bytes, vault: Mapping[str, bytes]
) -> tuple[bytes, int]:
    """Resolve unescaped [TYPE_NN] tokens against vault and unescape [\\TYPE_NN] literals.

    Fails closed (HTTP 422 restoration_token_invalid) if any unescaped placeholder is absent
    from vault, uses malformed digits (e.g. [SSN_1]), or is truncated without ']'.
    """
    outbound_bytes.decode("utf-8", errors="strict")
    if b"[" not in outbound_bytes:
        return outbound_bytes, 0

    out = bytearray()
    cursor = 0
    resolved_count = 0
    for match in TOKEN_LIKE_RE.finditer(outbound_bytes):
        start, end = match.span()
        out.extend(outbound_bytes[cursor:start])
        slashes: bytes = match.group(1)
        cls_bytes: bytes = match.group(2)
        digits: bytes = match.group(3)
        closing: bytes | None = match.group(4)

        if slashes:
            # Escaped literal: strip exactly one leading backslash.
            out.extend(b"[")
            out.extend(slashes[1:])
            out.extend(cls_bytes)
            out.extend(b"_")
            out.extend(digits)
            if closing is not None:
                out.extend(closing)
        else:
            if closing is None:
                raise RestorationError("truncated_placeholder", byte_offset=start)
            if len(digits) < 2:
                raise RestorationError("malformed_placeholder_digits", byte_offset=start)
            token = f"[{cls_bytes.decode('ascii')}_{digits.decode('ascii')}]"
            surface = vault.get(token)
            if surface is None:
                raise RestorationError("unknown_placeholder_token", byte_offset=start)
            out.extend(surface)
            resolved_count += 1
        cursor = end

    out.extend(outbound_bytes[cursor:])
    return bytes(out), resolved_count


def restore_outbound(outbound_bytes: bytes, vault: Mapping[str, bytes]) -> bytes:
    restored, _ = restore_outbound_with_count(outbound_bytes, vault)
    return restored


def verify_input_roundtrip(
    raw_bytes: bytes, masked_bytes: bytes, vault: Mapping[str, bytes]
) -> bool:
    restored = restore_outbound(masked_bytes, vault)
    if restored != raw_bytes:
        return False
    return hashlib.sha256(restored).digest() == hashlib.sha256(raw_bytes).digest()
