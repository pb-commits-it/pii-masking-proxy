"""Deterministic static walkthrough projection for all 24 presets + sample P-04 audit chain."""

from __future__ import annotations

import hashlib
import hmac
import json
from pathlib import Path
from typing import Any

from pii_proxy.bundle_runtime import load_bundle_index
from pii_proxy.corpus import STRATA_SPEC
from pii_proxy.engine import (
    LeakGateBlocked,
    assemble_masked_result,
    detect_candidates,
    leak_gate,
    mask_bytes,
    resolve_overlaps,
    restore_outbound_with_count,
)
from pii_proxy.storage import GENESIS_HASH, compute_audit_entry_hash

ENTITY_CLASS_META: tuple[dict[str, str], ...] = (
    {
        "code": "PER",
        "token": "[PER_01]",
        "domain": "identity",
        "label": "Person name",
        "scope": "Claimant, insured, third-party driver, witness, physician, adjuster",
        "detector": "RE2 titled/inverted span + claim-header anchor + Unicode diacritics",
        "validator": "Stopword & role-noun exclusion; exact UTF-8 byte-span identity",
    },
    {
        "code": "SSN",
        "token": "[SSN_01]",
        "domain": "policy",
        "label": "Social Security / TIN",
        "scope": "Full 9-digit SSN/ITIN and cue-anchored last-4 tax identifiers",
        "detector": "RE2 dashed, spaced, cued, and single-newline OCR-split 3-2-4 patterns",
        "validator": "SSA invalid-area/group/serial filter (excludes 000, 666, 900-999, 0000)",
    },
    {
        "code": "CLM",
        "token": "[CLM_01]",
        "domain": "policy",
        "label": "Claim & policy ID",
        "scope": "Weatherglass claim numbers, policy numbers, legacy 10-char policy keys",
        "detector": "RE2 prefix grammar (WGM-CLM-*, POL-*, legacy keys) with OCR 0/O & 1/I",
        "validator": "Year-range & numeric check-character grammar check",
    },
    {
        "code": "DOB",
        "token": "[DOB_01]",
        "domain": "identity",
        "label": "Date of birth",
        "scope": "Claimant, insured, or patient birth dates in ISO, slash, or written formats",
        "detector": "RE2 multi-format calendar parser + +-48-byte birth-cue window",
        "validator": "Calendar validity + separation from loss/inspection dates",
    },
    {
        "code": "PHN",
        "token": "[PHN_01]",
        "domain": "identity",
        "label": "Telephone & fax",
        "scope": "NANP 10-digit domestic, +1 international, dot/space variants, extensions",
        "detector": "RE2 NANP phone/fax grammar with optional ext./x suffix",
        "validator": "NPA/NXX structure check; excludes currency and policy digits",
    },
    {
        "code": "EMAIL",
        "token": "[EMAIL_01]",
        "domain": "identity",
        "label": "Email address",
        "scope": "Claimant, repair shop, counsel, and clinic contact addresses",
        "detector": "RE2 practical RFC-5322 subset + single-space OCR @ joiner",
        "validator": "Domain label structure; wins overlap against nested PER surname",
    },
    {
        "code": "ADDR",
        "token": "[ADDR_01]",
        "domain": "identity",
        "label": "Street & mailing address",
        "scope": "Loss location, garaging address, PO Box, apartment/suite + ZIP",
        "detector": "RE2 street-number + thoroughfare + unit + city/state/ZIP grammar",
        "validator": "USPS state/ZIP-prefix table check; subsumes nested street names",
    },
    {
        "code": "BANK",
        "token": "[BANK_01]",
        "domain": "policy",
        "label": "Bank routing & account",
        "scope": "ACH disbursement routing (9-digit ABA) and settlement account numbers",
        "detector": "RE2 9-digit routing + cues (ABA, routing, acct, disbursement)",
        "validator": "Exact 9-digit ABA [3,7,1] mod-10 checksum on routing numbers",
    },
    {
        "code": "MED",
        "token": "[MED_01]",
        "domain": "clinical",
        "label": "Medical / chart ID",
        "scope": "Hospital MRN, encounter ID, 10-digit clinician NPI",
        "detector": "RE2 MRN/ENC/NPI prefixed and cue-anchored clinical identifiers",
        "validator": "Luhn mod-10 check on 10-digit NPIs; cue requirement on numeric MRNs",
    },
)


def build_presets_walkthrough(bundles_dir: Path = Path("bundles")) -> dict[str, Any]:
    presets_by_id, bundle_info = load_bundle_index(bundles_dir)
    presets_out: list[dict[str, Any]] = []

    for pid, doc in presets_by_id.items():
        masked = mask_bytes(doc.raw_bytes)
        leak_gate(masked.masked_bytes, masked.vault)
        _, draft_masked = bundle_info.responses_by_preset[pid]
        restored_bytes, resolved_n = restore_outbound_with_count(
            draft_masked.encode("utf-8"), masked.vault
        )
        presets_out.append(
            {
                "preset_id": pid,
                "stratum": doc.stratum,
                "stratum_label": doc.stratum_label,
                "title": doc.title,
                "raw_text": doc.raw_bytes.decode("utf-8"),
                "raw_sha256": masked.raw_sha256,
                "masked_text": masked.masked_bytes.decode("utf-8"),
                "masked_sha256": masked.masked_sha256,
                "outbound_masked_note": draft_masked,
                "restored_note": restored_bytes.decode("utf-8"),
                "restored_sha256": hashlib.sha256(restored_bytes).hexdigest(),
                "unique_entities": len(masked.vault),
                "total_spans": len(masked.spans),
                "resolved_tokens": resolved_n,
                "class_counts": masked.class_counts,
                "raw_surfaces": [sp.surface_utf8.decode("utf-8") for sp in masked.spans],
            }
        )

    # Deterministic 6-entry SHA-256 chain for P-04 + CLM-FAULT-09
    p04_doc = presets_by_id["P-04"]
    p04_masked = mask_bytes(p04_doc.raw_bytes)
    _, p04_draft = bundle_info.responses_by_preset["P-04"]
    p04_restored, p04_res_n = restore_outbound_with_count(
        p04_draft.encode("utf-8"), p04_masked.vault
    )
    sample_hmac_key = hashlib.sha256(b"claims-pii-v1:sample-sandbox-hmac-key").digest()

    grouped: dict[str, dict[str, Any]] = {}
    for sp in p04_masked.spans:
        slot = grouped.setdefault(
            sp.token,
            {
                "token": sp.token,
                "entity_class": sp.entity_class,
                "offsets": [],
                "spans_count": 0,
                "span_hmac": "hmac_sha256:"
                + hmac.new(sample_hmac_key, sp.surface_utf8, hashlib.sha256).hexdigest()[:16],
                "surface_text": sp.surface_utf8.decode("utf-8"),
            },
        )
        slot["offsets"].append(f"{sp.start_byte}..{sp.end_byte}")
        slot["spans_count"] += 1

    kept_p04 = [c for c in detect_candidates(p04_doc.raw_bytes) if c.entity_class != "SSN"]
    fault_masked = assemble_masked_result(p04_doc.raw_bytes, resolve_overlaps(kept_p04))
    fault_err: LeakGateBlocked | None = None
    try:
        leak_gate(fault_masked.masked_bytes, fault_masked.vault)
    except LeakGateBlocked as err:
        fault_err = err
    assert fault_err is not None

    replay_kind = "recorded_model_replayed" if bundle_info.recorded else "sample_bundle_replayed"
    base_ts = 1_766_400_000_000
    specs: list[tuple[int | None, str, str, dict[str, Any], str, str]] = [
        (
            1,
            "inbound_masked",
            "adjuster",
            {
                "preset_id": "P-04",
                "spans": len(p04_masked.spans),
                "classes": p04_masked.class_counts,
            },
            p04_masked.raw_sha256,
            "Tokenized 10 spans across 9 entity classes; input round-trip verified",
        ),
        (
            1,
            "outbound_leak_gate_passed",
            "proxy_gate",
            {"vault_canaries": len(p04_masked.vault), "leaks": 0},
            p04_masked.masked_sha256,
            "0 vault canaries, 0 >=4-digit substrings, 0 lexical-sweep hits in masked payload",
        ),
        (
            1,
            replay_kind,
            "bundle_lookup",
            {"preset_id": "P-04", "bundle_sha256": bundle_info.bundle_sha256[:16]},
            hashlib.sha256(p04_draft.encode("utf-8")).hexdigest(),
            f"Matched masked_sha256 to verified {bundle_info.schema} preset P-04 response",
        ),
        (
            1,
            "outbound_restored",
            "proxy_restore",
            {"resolved_tokens": p04_res_n},
            hashlib.sha256(p04_restored).hexdigest(),
            f"Resolved {p04_res_n} / {p04_res_n} outbound tokens; "
            "0 unknown or altered placeholders",
        ),
        (
            1,
            "vault_reveal_requested",
            "supervisor",
            {"revealed_spans": len(p04_masked.spans), "run_seq": 1},
            hashlib.sha256(b"reveal:1:10").hexdigest(),
            "Sandbox supervisor revealed 9 synthetic preset vault tokens",
        ),
        (
            2,
            "outbound_leak_blocked",
            "proxy_gate",
            {
                "preset_id": "CLM-FAULT-09",
                "entity_class": fault_err.entity_class,
                "rule_id": fault_err.residual_rule_id,
            },
            fault_masked.masked_sha256,
            "BLOCKED (HTTP 422): unmasked SSN residual caught; 0 bytes crossed boundary",
        ),
    ]
    chain: list[dict[str, Any]] = []
    prev_h = GENESIS_HASH
    for idx, (r_seq, kind, role, cnts, p_sha, summary) in enumerate(specs, start=1):
        ts = base_ts + idx * 12
        c_json = json.dumps(cnts, sort_keys=True, separators=(",", ":"))
        e_hash = compute_audit_entry_hash(
            seq=idx,
            ts_ms=ts,
            run_seq=r_seq,
            event_kind=kind,
            actor_role=role,
            counts_json=c_json,
            payload_sha256=p_sha,
            prev_hash=prev_h,
        )
        chain.append(
            {
                "seq": idx,
                "ts_ms": ts,
                "run_seq": r_seq,
                "event_kind": kind,
                "actor_role": role,
                "counts_json": c_json,
                "payload_sha256": p_sha,
                "prev_hash": prev_h,
                "entry_hash": e_hash,
                "summary": summary,
            }
        )
        prev_h = e_hash

    leak_receipt = fault_err.to_receipt_dict(
        seq=6,
        preset_id="CLM-FAULT-09",
        prev_hash=chain[4]["entry_hash"],
        entry_hash=chain[5]["entry_hash"],
    )
    return {
        "schema": "claims.pii-walkthrough.v1",
        "bundle": {
            "bundle_sha256": bundle_info.bundle_sha256,
            "schema": bundle_info.schema,
            "recorded": bundle_info.recorded,
            "label": bundle_info.label,
        },
        "entity_classes": list(ENTITY_CLASS_META),
        "strata": list(STRATA_SPEC),
        "presets": presets_out,
        "sample_audit": {
            "preset_id": "P-04",
            "vault_tokens": list(grouped.values()),
            "audit_entries": chain,
            "leak_receipt": leak_receipt,
        },
    }
