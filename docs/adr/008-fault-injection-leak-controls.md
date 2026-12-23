# ADR 008 (D8) — Rule-drop fault-injection controls in CI before reporting zero leaks

- **Status:** Accepted
- **Context:** Claiming `0 / 400` outbound leaks is vacuous if the outbound leak gate or benchmark scorer fails to trigger when a primary recognizer misses an identifier.
- **Decision:** Run nine mutated rule-drop fault-injection control passes (`CLM-FAULT-01`…`09`, disabling one primary entity class or OCR-split SSN pattern per control) in `pii-proxy fault-controls --check` and CI, requiring the outbound leak gate and benchmark scorer to block and flag `100%` of injected leaks before accepting any held-out evaluation.
- **Consequences:** Both the runtime fail-closed gate and the offline benchmark scorer are proven active on every push.
