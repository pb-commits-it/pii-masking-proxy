# ADR 003 (D3) — Dual-check fail-closed outbound leak gate

- **Status:** Accepted
- **Context:** If a primary pattern misses an OCR-corrupted or unusually formatted identifier, forwarding partially masked text across the model boundary leaks PII silently.
- **Decision:** Run `leak_gate(masked_bytes, vault)` on unescaped masked payloads before any bundle lookup, model call, or rules transform. Combine (1) exact, case-folded, Unicode NFKC-folded, and `>= 4`-digit normalized vault-canary substring checks with (2) an independent high-recall secondary residual detector (`3-2-4` digit clusters, `@` email fragments, ABA-valid 9-digit runs, clinical prefixes). Any hit halts processing with `HTTP 422 · outbound_leak_blocked`, forwards zero bytes, and records a non-identifying block receipt (`raw_identifier_logged: false`).
- **Consequences:** Missed primary spans fail closed inside the trust boundary instead of leaking outbound.
