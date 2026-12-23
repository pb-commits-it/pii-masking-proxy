# Architectural Decision Records (`D1`–`D9`)

| ADR | Decision |
|---|---|
| [`001-linear-time-re2-validators.md`](001-linear-time-re2-validators.md) | **D1:** Linear-time `google-re2` + deterministic checksum/cue validators, zero ML NER weights in the live service |
| [`002-bijective-escaping-and-byte-vault.md`](002-bijective-escaping-and-byte-vault.md) | **D2:** Exact UTF-8 byte-keyed tokens + `[\TYPE_NN]` literal-bracket escaping |
| [`003-dual-canary-fail-closed-leak-gate.md`](003-dual-canary-fail-closed-leak-gate.md) | **D3:** Dual-check fail-closed outbound leak gate (`422 outbound_leak_blocked`) |
| [`004-split-preset-sqlite-vs-ram-custom.md`](004-split-preset-sqlite-vs-ram-custom.md) | **D4:** Hard split between durable preset SQLite and `2,048 B` RAM-only custom visitor text |
| [`005-deterministic-rules-template.md`](005-deterministic-rules-template.md) | **D5:** Live deterministic structured-claim rules template (`INTAKE_RULE_V1`) for custom restoration |
| [`006-standalone-session-and-static-fallback.md`](006-standalone-session-and-static-fallback.md) | **D6:** Shared `SessionAuthority` in production, embedded `SessionAuthority` in `walkthrough.sh`, static preset fallback when unreachable |
| [`007-claims-pii-v1-corpus-and-splits.md`](007-claims-pii-v1-corpus-and-splits.md) | **D7:** `500`-claim public-seed corpus (`100` dev, `400` held-out) + `24` disjoint UI presets (`claims-pii-v1`) |
| [`008-fault-injection-leak-controls.md`](008-fault-injection-leak-controls.md) | **D8:** Rule-drop fault-injection controls in CI before reporting zero leaks |
| [`009-masked-before-recording-preset-bundle.md`](009-masked-before-recording-preset-bundle.md) | **D9:** Single-turn `Qwen3-8B` (`llm.chat.v1`) preset bundle masked *before* loopback recording |
