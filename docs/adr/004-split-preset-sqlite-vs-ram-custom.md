# ADR 004 (D4) — Hard split between durable preset SQLite and `2,048 B` RAM-only custom text

- **Status:** Accepted
- **Context:** Known synthetic presets (`P-01`…`P-24`) safely demonstrate a durable SQLite token vault, supervisor reveal, and hash-chained audit ledger, whereas untrusted visitor text pasted into `/custom/mask-preview` could accidentally contain real personal data.
- **Decision:** Enforce two disjoint runtime code paths. `/presets/{preset_id}/run` lazily opens `v1/<sandbox_id>_<generation>.db` (`STRICT`, `WAL`, `synchronous=FULL`). `/custom/mask-preview` enforces a streamed `2,048`-byte ceiling before parsing (`413 body_too_large`), keeps transient mappings on the request stack only, records only token counts, entity classes, and ephemeral random-keyed HMAC-SHA256 digests in a bounded RAM ring, sets `Cache-Control: no-store` and `RLIMIT_CORE = 0`, and writes zero bytes to SQLite, logs, temp files, or browser storage.
- **Consequences:** Untrusted visitor text leaves zero persistent footprint while synthetic presets retain full auditability.
