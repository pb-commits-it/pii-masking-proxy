"""Deterministic structured-claim rules template for custom visitor text (ADR 005 / D5)."""

from __future__ import annotations

from pii_proxy.engine.types import MaskResult


def build_rules_summary(mask_result: MaskResult) -> bytes:
    """Emit INTAKE_RULE_V1 summary strictly over masked placeholders (never raw PII)."""

    def pick(cls: str) -> str:
        toks = [tok for tok, t_cls in mask_result.token_classes.items() if t_cls == cls]
        return ", ".join(toks) if toks else "none"

    contacts = [val for val in (pick("PHN"), pick("EMAIL")) if val != "none"]
    contact_str = ", ".join(contacts) if contacts else "none"

    segments = [
        f"claim={pick('CLM')}",
        f"party={pick('PER')}",
        f"dob={pick('DOB')}",
        f"tax_token={pick('SSN')}",
        f"contact={contact_str}",
    ]
    for extra_cls, label in (
        ("ADDR", "address"),
        ("MED", "clinical"),
        ("BANK", "disbursement"),
    ):
        val = pick(extra_cls)
        if val != "none":
            segments.append(f"{label}={val}")

    summary = "INTAKE_RULE_V1 :: " + " | ".join(segments)
    return summary.encode("utf-8")
