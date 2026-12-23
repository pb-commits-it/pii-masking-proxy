"""Deterministic claims-pii-v1 generator (100 dev + 400 held-out + 24 disjoint presets)."""

from __future__ import annotations

import functools
import hashlib
import json
from typing import Any

from pii_proxy.corpus.pools import (
    Sha256CounterStream,
    make_address,
    make_bank,
    make_claim_id,
    make_dob,
    make_email,
    make_med,
    make_person,
    make_phone,
    make_ssn,
)
from pii_proxy.corpus.presets_data import build_presets
from pii_proxy.corpus.types import (
    CORPUS_SCHEMA,
    PUBLIC_SEED_INT,
    PUBLIC_SEED_NAME,
    STRATA_SPEC,
    CorpusDocument,
    GeneratedCorpus,
    GoldSpan,
    RenderBuilder,
)


def _canonical_bytes(obj: Any) -> bytes:
    return (
        json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False) + "\n"
    ).encode("utf-8")


def _render_claim(
    *,
    split: str,
    doc_id: str,
    global_idx: int,
    stratum_key: str,
    stratum_label: str,
    rng: Sha256CounterStream,
) -> CorpusDocument:
    fam_variant = 1 + rng.randbelow(3)
    prefix = "dev" if split == "development" else "held-out"
    template_family = f"{prefix}/{stratum_key}/fam-{fam_variant}"

    use_diacritic = stratum_key == "bracket_unicode" or (
        stratum_key == "ocr_splits" and global_idx % 3 == 0
    )
    use_nfd = stratum_key == "bracket_unicode" and global_idx % 2 == 1
    p1_name, p1_slug, p1_key = make_person(
        split, global_idx * 3, diacritic=use_diacritic, nfd=use_nfd
    )
    p2_name, _, p2_key = make_person(split, global_idx * 3 + 1, diacritic=False, nfd=False)

    ocr_mode = stratum_key == "ocr_splits"
    clm_surf, clm_key = make_claim_id(split, global_idx, ocr_noise=ocr_mode and global_idx % 2 == 0)
    ssn_surf, ssn_key = make_ssn(
        split,
        global_idx,
        ocr_wrap=ocr_mode,
        ocr_char=ocr_mode and global_idx % 3 == 1,
    )
    dob_surf, dob_key = make_dob(split, global_idx, fmt=rng.randbelow(3))
    phn_surf, phn_key = make_phone(split, global_idx, dotted=ocr_mode or global_idx % 2 == 1)
    email_surf, email_key = make_email(
        split, global_idx, p1_slug, ocr_space=ocr_mode and global_idx % 2 == 1
    )
    embed = p1_name if stratum_key == "overlapping_spans" else None
    addr_surf, addr_key = make_address(split, global_idx, embed_name=embed)
    bank_surf, bank_key = make_bank(split, global_idx)
    med_surf, med_key = make_med(
        split,
        global_idx,
        use_npi=(stratum_key == "ach_medical" and global_idx % 2 == 0) or global_idx % 5 == 0,
    )

    loss_day = 1 + (global_idx % 27)
    b = RenderBuilder()
    if split == "development":
        b.text(
            f"DEV INTAKE MEMO [ref 000-12-9999, "
            f"reserve $1,{200 + (global_idx % 700):03d}.00] :: File "
        )
        b.span("CLM", clm_surf, pool_key=clm_key)
        b.text(f" (loss date 2026-09-{loss_day:02d}; insured DOB ")
        b.span("DOB", dob_surf, pool_key=dob_key)
        b.text("). Policyholder ")
        b.span("PER", p1_name, pool_key=p1_key)
        b.text(" (SSN ")
        b.span("SSN", ssn_surf, pool_key=ssn_key)
        b.text(") garaged at ")
        b.span("ADDR", addr_surf, pool_key=addr_key)
        b.text(".")
    else:
        b.text(f"CLAIM NOTICE [inv 987654320, est $2,{100 + (global_idx % 800):03d}.00] — Case ")
        b.span("CLM", clm_surf, pool_key=clm_key)
        b.text(
            f" (collision date 2026-10-{loss_day:02d}, "
            f"inspection date 10/{loss_day:02d}/2026; claimant DOB "
        )
        b.span("DOB", dob_surf, pool_key=dob_key)
        b.text("). Insured claimant ")
        b.span("PER", p1_name, pool_key=p1_key)
        b.text(", tax ID ")
        b.span("SSN", ssn_surf, pool_key=ssn_key)
        b.text(", loss address ")
        b.span("ADDR", addr_surf, pool_key=addr_key)
        b.text(".")

    if stratum_key == "coref_multiparty":
        b.text(" Witness ")
        b.span("PER", p2_name, pool_key=p2_key)
        b.text(" corroborated statement from claimant ")
        b.span("PER", p1_name, pool_key=p1_key)
        b.text(".")
    else:
        b.text(" Follow-up confirmed with ")
        b.span("PER", p1_name, pool_key=p1_key)
        b.text(".")

    b.text(" Contact ")
    b.span("PHN", phn_surf, pool_key=phn_key)
    b.text(" or ")
    b.span("EMAIL", email_surf, pool_key=email_key)
    b.text("; medical attachment ")
    b.span("MED", med_surf, pool_key=med_key)
    b.text("; disbursement instruction ")
    b.span("BANK", bank_surf, pool_key=bank_key)
    b.text(".")

    if stratum_key == "bracket_unicode":
        lit = "[SSN_01]" if global_idx % 2 == 0 else "[\\PER_02] and [SSN_01]"
        b.text(f' Free-text attachment contains literal string "{lit}" before tokenization.')

    # Realistic non-PII internal form tag on ~3.5% of claims testing conservative over-masking
    if global_idx % 28 == 9:
        form_no = (91000 if split == "development" else 95000) + global_idx
        b.text(f" Internal routing template POL-FORM-{form_no} attached.")
    if global_idx % 50 == 25:
        eponym = "Dr. Harvey Cushing" if split == "held-out" else "Dr. Thomas Addison"
        b.text(f" Neurological protocol named after {eponym} noted.")

    return b.build(
        doc_id=doc_id,
        split=split,
        stratum=stratum_key,
        stratum_label=stratum_label,
        title=f"{stratum_label} ({doc_id})",
        template_family=template_family,
    )


@functools.lru_cache(maxsize=4)
def _generate_split(split: str) -> tuple[CorpusDocument, ...]:
    rng = Sha256CounterStream(split, seed_int=PUBLIC_SEED_INT)
    count_key = "dev" if split == "development" else "held_out"
    id_prefix = "D" if split == "development" else "H"
    docs: list[CorpusDocument] = []
    seq = 0
    for stratum in STRATA_SPEC:
        n_docs = int(stratum[count_key])
        for _ in range(n_docs):
            seq += 1
            docs.append(
                _render_claim(
                    split=split,
                    doc_id=f"{id_prefix}-{seq:03d}",
                    global_idx=seq,
                    stratum_key=str(stratum["key"]),
                    stratum_label=str(stratum["label"]),
                    rng=rng,
                )
            )
    return tuple(docs)


def _jsonl_sha256(docs: tuple[CorpusDocument, ...]) -> str:
    h = hashlib.sha256()
    for doc in docs:
        h.update(_canonical_bytes(doc.to_dict()))
    return h.hexdigest()


def generate_corpus(*, tamper_first_span_for_test: bool = False) -> GeneratedCorpus:
    dev = _generate_split("development")
    held_out = _generate_split("held-out")
    presets = build_presets()

    if tamper_first_span_for_test:
        first = held_out[0]
        bad_span = GoldSpan(
            entity_class=first.gold_spans[0].entity_class,
            start_byte=first.gold_spans[0].start_byte + 1,
            end_byte=first.gold_spans[0].end_byte,
            surface_utf8=first.gold_spans[0].surface_utf8,
            pool_key=first.gold_spans[0].pool_key,
        )
        tampered_doc = CorpusDocument(
            doc_id=first.doc_id,
            split=first.split,
            stratum=first.stratum,
            stratum_label=first.stratum_label,
            title=first.title,
            template_family=first.template_family,
            raw_bytes=first.raw_bytes,
            raw_sha256=first.raw_sha256,
            gold_spans=(bad_span, *first.gold_spans[1:]),
        )
        held_out = (tampered_doc, *held_out[1:])

    dev_sha = _jsonl_sha256(dev)
    ho_sha = _jsonl_sha256(held_out)
    pr_sha = _jsonl_sha256(presets)
    summary = {
        "schema": CORPUS_SCHEMA,
        "seed_name": PUBLIC_SEED_NAME,
        "public_seed": PUBLIC_SEED_INT,
        "counts": {
            "development": len(dev),
            "held_out": len(held_out),
            "presets": len(presets),
            "benchmark_total": len(dev) + len(held_out),
        },
        "digests": {
            "development_jsonl_sha256": dev_sha,
            "held_out_jsonl_sha256": ho_sha,
            "presets_jsonl_sha256": pr_sha,
        },
    }
    summary["manifest_sha256"] = hashlib.sha256(_canonical_bytes(summary)).hexdigest()
    return GeneratedCorpus(
        development=dev,
        held_out=held_out,
        presets=presets,
        manifest=summary,
    )
