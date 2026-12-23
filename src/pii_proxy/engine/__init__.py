"""Public API for pii_proxy.engine."""

from __future__ import annotations

from pii_proxy.engine.escape import TOKEN_LIKE_RE, escape_literals
from pii_proxy.engine.leak_gate import blank_exact_vault_tokens, leak_gate
from pii_proxy.engine.mask import assemble_masked_result, mask_bytes, resolve_overlaps
from pii_proxy.engine.patterns import detect_candidates
from pii_proxy.engine.restore import (
    restore_outbound,
    restore_outbound_with_count,
    verify_input_roundtrip,
)
from pii_proxy.engine.rules_template import build_rules_summary
from pii_proxy.engine.span_validators import (
    claim_id_valid,
    email_valid,
    nanp_phone_valid,
    person_name_valid,
)
from pii_proxy.engine.types import (
    CLASS_PRIORITY,
    ENTITY_CLASSES,
    CandidateSpan,
    LeakGateBlocked,
    LeakGateVerdict,
    MaskResult,
    RestorationError,
    VaultSpan,
)
from pii_proxy.engine.validators import (
    aba_routing_valid,
    calendar_date_valid,
    dob_context_valid,
    normalize_ocr_digits,
    npi_luhn_valid,
    ssa_ssn_valid,
    usps_state_zip_valid,
)

__all__ = [
    "CLASS_PRIORITY",
    "ENTITY_CLASSES",
    "TOKEN_LIKE_RE",
    "CandidateSpan",
    "LeakGateBlocked",
    "LeakGateVerdict",
    "MaskResult",
    "RestorationError",
    "VaultSpan",
    "aba_routing_valid",
    "assemble_masked_result",
    "blank_exact_vault_tokens",
    "build_rules_summary",
    "calendar_date_valid",
    "claim_id_valid",
    "detect_candidates",
    "dob_context_valid",
    "email_valid",
    "escape_literals",
    "leak_gate",
    "mask_bytes",
    "nanp_phone_valid",
    "normalize_ocr_digits",
    "npi_luhn_valid",
    "person_name_valid",
    "resolve_overlaps",
    "restore_outbound",
    "restore_outbound_with_count",
    "ssa_ssn_valid",
    "usps_state_zip_valid",
    "verify_input_roundtrip",
]
