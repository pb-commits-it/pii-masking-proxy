"""Wilson 95% score intervals and 10,000-resample cluster bootstrap for span P/R/F1."""

from __future__ import annotations

import functools
import hashlib
import math
from typing import Any

WILSON_Z_95 = 1.959963984540054
BOOTSTRAP_RESAMPLES = 10_000
BOOTSTRAP_SEED_TAG = "claims.pii-masking.v1:cluster-bootstrap:v1"


class SplitMix64:
    """Architecture-independent deterministic 64-bit PRNG for cluster-bootstrap draws."""

    def __init__(self, seed_tag: str) -> None:
        digest = hashlib.sha256(seed_tag.encode("utf-8")).digest()
        self._state = int.from_bytes(digest[:8], "big")

    def next_u64(self) -> int:
        self._state = (self._state + 0x9E3779B97F4A7C15) & 0xFFFFFFFFFFFFFFFF
        z = self._state
        z = ((z ^ (z >> 30)) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
        z = ((z ^ (z >> 27)) * 0x94D049BB133111EB) & 0xFFFFFFFFFFFFFFFF
        return (z ^ (z >> 31)) & 0xFFFFFFFFFFFFFFFF

    def randbelow(self, upper: int) -> int:
        if upper <= 0:
            raise ValueError("upper must be positive")
        if upper == 1:
            return 0
        mask = (1 << (upper - 1).bit_length()) - 1
        while True:
            cand = self.next_u64() & mask
            if cand < upper:
                return cand


def wilson_95_interval(successes: int, total: int) -> tuple[float, float]:
    if total <= 0:
        return (0.0, 0.0)
    if successes < 0 or successes > total:
        raise ValueError(f"Invalid successes={successes} for total={total}")
    z = WILSON_Z_95
    z2 = z * z
    n = float(total)
    p = successes / n
    denom = 1.0 + z2 / n
    center = (p + z2 / (2.0 * n)) / denom
    radicand = (p * (1.0 - p)) / n + (z2 / (4.0 * n * n))
    half = (z * math.sqrt(max(0.0, radicand))) / denom
    return (round(max(0.0, center - half), 6), round(min(1.0, center + half), 6))


@functools.lru_cache(maxsize=8)
def generate_cluster_draws(
    num_clusters: int,
    *,
    num_resamples: int = BOOTSTRAP_RESAMPLES,
    seed_tag: str = BOOTSTRAP_SEED_TAG,
) -> tuple[tuple[int, ...], ...]:
    if num_clusters <= 0:
        return ()
    rng = SplitMix64(seed_tag)
    randbelow = rng.randbelow
    draws: list[tuple[int, ...]] = []
    for _ in range(num_resamples):
        counts = [0] * num_clusters
        for _ in range(num_clusters):
            counts[randbelow(num_clusters)] += 1
        draws.append(tuple(counts))
    return tuple(draws)


def compute_prf1_point(tp: int, fp: int, fn: int) -> tuple[float, float, float]:
    prec = tp / (tp + fp) if (tp + fp) > 0 else 1.0
    rec = tp / (tp + fn) if (tp + fn) > 0 else 1.0
    f1 = (2.0 * prec * rec / (prec + rec)) if (prec + rec) > 0.0 else 0.0
    return (round(prec, 6), round(rec, 6), round(f1, 6))


def cluster_bootstrap_prf1(
    per_doc_counts: tuple[tuple[int, int, int], ...],
    *,
    num_resamples: int = BOOTSTRAP_RESAMPLES,
    seed_tag: str = BOOTSTRAP_SEED_TAG,
) -> dict[str, Any]:
    """Compute micro P, R, F1 and 10,000-resample cluster-bootstrap 95% CIs across claims."""
    total_tp = sum(t[0] for t in per_doc_counts)
    total_fp = sum(t[1] for t in per_doc_counts)
    total_fn = sum(t[2] for t in per_doc_counts)
    p_pt, r_pt, f1_pt = compute_prf1_point(total_tp, total_fp, total_fn)

    n_docs = len(per_doc_counts)
    if n_docs == 0 or (total_fp == 0 and total_fn == 0):
        return {
            "tp": total_tp,
            "fp": total_fp,
            "fn": total_fn,
            "precision": {"point": p_pt, "ci95_cluster_bootstrap": [p_pt, p_pt]},
            "recall": {"point": r_pt, "ci95_cluster_bootstrap": [r_pt, r_pt]},
            "f1": {"point": f1_pt, "ci95_cluster_bootstrap": [f1_pt, f1_pt]},
        }

    draws = generate_cluster_draws(n_docs, num_resamples=num_resamples, seed_tag=seed_tag)
    tp_vec = tuple(t[0] for t in per_doc_counts)
    sparse_fp = tuple((i, t[1]) for i, t in enumerate(per_doc_counts) if t[1] != 0)
    sparse_fn = tuple((i, t[2]) for i, t in enumerate(per_doc_counts) if t[2] != 0)
    mul = int.__mul__

    precs: list[float] = []
    recs: list[float] = []
    f1s: list[float] = []
    for counts in draws:
        tp_s = sum(map(mul, counts, tp_vec))
        fp_s = sum(counts[i] * v for i, v in sparse_fp) if sparse_fp else 0
        fn_s = sum(counts[i] * v for i, v in sparse_fn) if sparse_fn else 0
        pr = tp_s / (tp_s + fp_s) if (tp_s + fp_s) > 0 else 1.0
        rc = tp_s / (tp_s + fn_s) if (tp_s + fn_s) > 0 else 1.0
        f1 = (2.0 * pr * rc / (pr + rc)) if (pr + rc) > 0.0 else 0.0
        precs.append(pr)
        recs.append(rc)
        f1s.append(f1)

    precs.sort()
    recs.sort()
    f1s.sort()
    lo_i = max(0, int(0.025 * len(draws)) - 1)
    hi_i = min(len(draws) - 1, len(draws) - 1 - lo_i)
    return {
        "tp": total_tp,
        "fp": total_fp,
        "fn": total_fn,
        "precision": {
            "point": p_pt,
            "ci95_cluster_bootstrap": [round(precs[lo_i], 6), round(precs[hi_i], 6)],
        },
        "recall": {
            "point": r_pt,
            "ci95_cluster_bootstrap": [round(recs[lo_i], 6), round(recs[hi_i], 6)],
        },
        "f1": {
            "point": f1_pt,
            "ci95_cluster_bootstrap": [round(f1s[lo_i], 6), round(f1s[hi_i], 6)],
        },
    }
