# ADR 007 (D7) — `500`-claim public-seed corpus (`100` dev, `400` held-out) and `24` disjoint presets

- **Status:** Accepted
- **Context:** Reporting leak, precision, and recall rates requires a reproducible corpus large enough for narrow confidence intervals and strictly isolated from UI showcase presets and rule-tuning examples.
- **Decision:** Generate `100` development claims, `400` held-out benchmark claims, and `24` UI presets (`P-01`…`P-24`) deterministically from public seed `claims-pii-v1` (`20260601`) across six adversarial strata using disjoint template variants and disjoint synthetic identifier pools, validated by an independent reference span/disjointness oracle (`oracle.py`) and reported with 95% Wilson (`<= +-4.8` pts at `n = 400`) and 10,000-resample cluster-bootstrap intervals.
- **Consequences:** Anyone can verify byte-identical corpus generation (`pii-proxy corpus --check`) and held-out metrics offline without a GPU.
