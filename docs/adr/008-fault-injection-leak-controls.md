# ADR 008 (D8) — Fault-injection and pattern-narrowing controls across synthetic and OOD suites

- **Status:** Accepted
- **Context:** Reporting `0 / 400` in-distribution leaks is insufficient if the outbound leak gate shares patterns with the primary masker or is never tested on narrowed rules and out-of-distribution inputs.
- **Decision:** Run nine class-drop fault controls (`CLM-FAULT-01`…`09`) in `pii-proxy fault-controls --check` via candidate filtering against the standalone `lexical_scan.py` gate, AND run sub-rule pattern-narrowing candidate-filtering mutations over the 62-item hand-written synthetic OOD suite in `pii-proxy eval-ood --check`, reporting the exact independent catch rate (`87.0%`, `20 / 23`) alongside OOD residual leaks (`14 / 62`).
- **Consequences:** Both the runtime lexical gate and offline benchmark scorer are verified with zero shared compiled regex objects or validator functions (while domain prefix grammars for `CLM`/`MED`/NANP target the same identifier formats).
