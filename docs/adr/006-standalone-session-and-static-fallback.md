# ADR 006 (D6) — Shared `SessionAuthority`, standalone `walkthrough.sh`, and static fallback

- **Status:** Accepted
- **Context:** Behind nginx, visitor sandboxes share the `field_visitor` cookie validated via `auth_request`, while anyone cloning `pii-masking-proxy` alone needs a one-command local sandbox and graceful behavior when the backend socket is offline.
- **Decision:** Support Unix-socket headers (`X-Field-Sandbox`, `X-Field-Lease`) behind nginx, embed `field-kit`'s `SessionAuthority` (`--standalone-session`) inside `./scripts/walkthrough.sh` bound strictly to `127.0.0.1:8706`, allocate nothing on `GET` requests, and degrade cleanly in the Preact workbench (`Live sandbox unavailable · browsing sample preset walkthroughs`) with live mutations disabled fail-closed whenever `/api/v1/state` is unreachable.
- **Consequences:** Single-cookie isolation holds in production while every clean clone builds, tests, and runs standalone.
