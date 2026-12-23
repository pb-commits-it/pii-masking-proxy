"""Public API for pii_proxy.corpus."""

from __future__ import annotations

from pii_proxy.corpus.benchmark import (
    BENCHMARK_METHOD_ID,
    count_outbound_gold_leaks,
    evaluate_corpus_split,
    run_fault_injection_controls,
)
from pii_proxy.corpus.generate import generate_corpus
from pii_proxy.corpus.oracle import validate_corpus_with_oracle
from pii_proxy.corpus.stats import cluster_bootstrap_prf1, wilson_95_interval
from pii_proxy.corpus.types import (
    CORPUS_SCHEMA,
    PUBLIC_SEED_INT,
    PUBLIC_SEED_NAME,
    STRATA_SPEC,
    CorpusDocument,
    GeneratedCorpus,
    GoldSpan,
)

__all__ = [
    "BENCHMARK_METHOD_ID",
    "CORPUS_SCHEMA",
    "PUBLIC_SEED_INT",
    "PUBLIC_SEED_NAME",
    "STRATA_SPEC",
    "CorpusDocument",
    "GeneratedCorpus",
    "GoldSpan",
    "cluster_bootstrap_prf1",
    "count_outbound_gold_leaks",
    "evaluate_corpus_split",
    "generate_corpus",
    "run_fault_injection_controls",
    "validate_corpus_with_oracle",
    "wilson_95_interval",
]
