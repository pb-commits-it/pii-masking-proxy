"""Synthetic corpus (claims-pii-v1), oracle, fault controls, and 400-claim benchmark tests."""

from __future__ import annotations

import pytest

from pii_proxy.cli import main
from pii_proxy.corpus import (
    PUBLIC_SEED_INT,
    PUBLIC_SEED_NAME,
    STRATA_SPEC,
    CorpusDocument,
    GeneratedCorpus,
    GoldSpan,
    evaluate_corpus_split,
    generate_corpus,
    run_fault_injection_controls,
    validate_corpus_with_oracle,
)


def test_corpus_generation_determinism_and_counts() -> None:
    c1 = generate_corpus()
    c2 = generate_corpus()
    assert c1.manifest == c2.manifest
    assert c1.manifest["seed_name"] == PUBLIC_SEED_NAME == "claims-pii-v1"
    assert c1.manifest["public_seed"] == PUBLIC_SEED_INT == 20260601
    assert len(c1.development) == 100
    assert len(c1.held_out) == 400
    assert len(c1.presets) == 24
    assert len(STRATA_SPEC) == 6

    preset_ids = [doc.doc_id for doc in c1.presets]
    assert preset_ids == [f"P-{idx:02d}" for idx in range(1, 25)]
    by_id = {doc.doc_id: doc for doc in c1.presets}
    assert b"WGM-CLM-2026-08419" in by_id["P-04"].raw_bytes
    assert b"Elena V. Marlowe" in by_id["P-04"].raw_bytes
    assert "Renée Muñoz-Lindqvist".encode() in by_id["P-11"].raw_bytes
    assert b"419-00-\n8821" in by_id["P-11"].raw_bytes
    assert b"[SSN_01]" in by_id["P-19"].raw_bytes
    assert b"[PER_02]" in by_id["P-19"].raw_bytes


def test_independent_oracle_and_split_disjointness() -> None:
    corpus = generate_corpus()
    receipt = validate_corpus_with_oracle(corpus)
    assert receipt["valid"] is True
    assert receipt["checked_documents"] == 524
    assert receipt["split_disjoint"] is True
    assert receipt["template_families_disjoint"] is True

    # Mutating a single byte offset in a copy inside tests/ must fail the oracle
    first = corpus.held_out[0]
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
    tampered = GeneratedCorpus(
        development=corpus.development,
        held_out=(tampered_doc, *corpus.held_out[1:]),
        presets=corpus.presets,
        manifest=corpus.manifest,
    )
    with pytest.raises(ValueError, match="oracle"):
        validate_corpus_with_oracle(tampered)


def test_fault_injection_controls_catch_100_percent() -> None:
    report = run_fault_injection_controls()
    assert report["total_controls"] == 9
    assert report["blocked_by_leak_gate"] == 9
    assert report["flagged_by_scorer"] == 9
    assert report["catch_rate"] == 1.0
    fault09 = next(item for item in report["controls"] if item["control_id"] == "CLM-FAULT-09")
    assert fault09["entity_class"] == "SSN"
    assert fault09["triggered_gate"] == "secondary_residual_sweep"
    assert fault09["residual_rule_id"] == "RES_SSN_3_2_4_WRAP"


def test_held_out_400_claim_benchmark_and_cli_checks() -> None:
    corpus = generate_corpus()
    bench = evaluate_corpus_split(corpus, split="held-out")
    assert bench["denominator"] == 400
    assert bench["outbound_leak_count"] == 0
    assert bench["outbound_leak_blocked_documents"] == 0
    assert bench["zero_leak_documents"] == 400
    assert bench["input_roundtrip_exact_count"] == 400
    assert bench["input_roundtrip_rate"]["point"] == 1.0
    assert bench["micro"]["recall"]["point"] == 1.0
    assert 0.97 <= bench["micro"]["precision"]["point"] <= 1.0
    assert (
        bench["micro"]["precision"]["ci95_cluster_bootstrap"][0]
        <= bench["micro"]["precision"]["point"]
    )
    assert len(bench["by_class"]) == 9
    assert len(bench["by_stratum"]) == 6
    assert bench["latency_ms"]["p50"] > 0.0
    assert bench["latency_ms"]["p99"] >= bench["latency_ms"]["p50"]

    assert main(["corpus", "--check"]) == 0
    assert main(["fault-controls", "--check"]) == 0
    assert main(["eval", "--split", "held-out", "--check"]) == 0
