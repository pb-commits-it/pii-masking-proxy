"""Entry point for fieldkit.recorded_methods: claims.pii-masking.v1."""

from __future__ import annotations

from typing import Any

from fieldkit.common import InvalidArtifact


def verify_claims_pii_masking_v1(
    manifest: dict[str, Any], contents: dict[str, bytes]
) -> dict[str, Any]:
    _ = (manifest, contents)
    raise InvalidArtifact("claims.pii-masking.v1 verifier implemented in Slice 5")
