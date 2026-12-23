# ADR 009 (D9) — Single-turn `Qwen3-8B` (`llm.chat.v1`) preset bundle masked before recording

- **Status:** Accepted
- **Context:** The `24` synthetic UI presets pair deterministic masking and restoration with structured adjuster triage drafts, and must prove that even synthetic identifiers never enter the model server or published `bodies/` artifacts.
- **Decision:** Run `mask` and `leak_gate` inside `pii_proxy.record.runner` *before* sending `chat.request.v1` over loopback (`127.0.0.1` `/v1/chat/completions`, `Qwen3-8B` `Q4_K_M` on `one 12 GB RTX 5070`), export content-addressed `llm.chat.v1` bundles verified by `field-kit recorded verify` and `pii-proxy verify-bundle` (`0` raw preset canaries across all `bodies/`), and ship a clearly labelled `field.example-run.v1` (`recorded: false`, `Sample data · not a model run`) standalone bundle until the recorded GPU run lands.
- **Consequences:** Zero raw identifiers enter `bodies/`, and standalone sample vs recorded model runs are cryptographically and visually distinct.
