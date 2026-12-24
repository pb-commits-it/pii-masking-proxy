# `pii-masking-proxy` · Architecture

Diagrams: [`architecture.svg`](architecture.svg) (light) · [`architecture-dark.svg`](architecture-dark.svg) (dark) · Decisions: [`adr/README.md`](adr/README.md).

## 1. Problem and Engagement Scope

**Weatherglass Mutual** (Demo · fictional client; regional mutual insurer, claims intake) receives unstructured First Notice of Loss (FNOL) narratives, bodily-injury clinic attachments, repair estimates, and ACH disbursement instructions. Adjusters want a model to draft structured claim triage and settlement notes without exposing structured US claimant names, Social Security numbers, policy/claim numbers, dates of birth, phone numbers, email addresses, street addresses, bank routing/account numbers, or medical record identifiers across the model boundary.

Naive irreversible redaction (`[REDACTED]`) breaks multi-party claims: when an insured, a third-party driver, a witness, and an attending physician all become `[REDACTED]`, the model confuses roles and downstream claim fields cannot be populated. `pii-masking-proxy` places a deterministic, bijective typed-placeholder proxy around the model boundary:

1. **Inbound deterministic masking:** Replaces nine entity classes with numbered typed tokens (`[PER_01]`, `[SSN_01]`, `[CLM_01]`, `[DOB_01]`, `[PHN_01]`, `[EMAIL_01]`, `[ADDR_01]`, `[BANK_01]`, `[MED_01]`), escaping any pre-existing bracket literals (`[\TYPE_NN]`) so the transform is invertible over arbitrary UTF-8 input.
2. **Fail-closed outbound leak gate:** Blanks only exact unescaped vault tokens (`[TYPE_NN]` in `vault`) and scans the remaining payload against vault canaries plus a standalone 9-rule `google-re2` lexical scanner (`lexical_scan.py`, zero shared compiled regex objects or validator functions with `patterns.py`; domain prefix grammars for `CLM`/`MED`/NANP are independently re-expressed) before anything crosses the model boundary. Any hit aborts the request (`HTTP 422 · outbound_leak_blocked`), forwards zero bytes, and logs a non-identifying block receipt. Uncued free-prose names, spoken dates, and non-US addresses remain documented limits unless paired with statistical NER.
3. **Model or rules transform on masked tokens only:** Synthetic presets replay their verified `llm.chat.v1` bundle (`field.recorded-run.v1` once recorded on `one 12 GB RTX 5070`, or `field.example-run.v1` standalone sample data before recording) strictly over masked tokens. Visitor-supplied custom text never touches a model; it runs through a labelled deterministic structured-claim rules template.
4. **Exact byte restoration:** Substitutes every `[TYPE_NN]` token from the request's vault, verifies byte-exact round-trip (`SHA-256(restore(masked_input)) == SHA-256(raw_input)`), and fails closed (`HTTP 422 · restoration_token_invalid`) if any outbound token is unknown, missing, or altered.

- **Public route:** `/claims/pii-masking-proxy/` and Unix-socket API `/claims/pii-masking-proxy/api/v1/`.
- **Standalone guarantee:** A clean clone builds, tests, recomputes the `400`-claim benchmark, verifies bundles, and runs its own local loopback sandbox via `./scripts/walkthrough.sh` on `127.0.0.1:8706` with zero sibling repository checkouts. When the live API is unavailable, the UI degrades cleanly to verified static preset walkthroughs.
- **Labels:** Every screen carries `Demo · fictional client` and `Synthetic data`, `Sample data · not a model run` (or `Recorded model run` when backed by `field.recorded-run.v1`) on preset walkthroughs, and `Deterministic masking only · no model runs on visitor text` + `Visitor-supplied text · processed temporarily` on the custom input workbench.

## 2. Two Strictly Separated Runtime Paths

| Property | Path A · Synthetic preset claims | Path B · Visitor custom text |
|---|---|---|
| **Endpoint** | `POST /claims/pii-masking-proxy/api/v1/presets/{preset_id}/run` | `POST /claims/pii-masking-proxy/api/v1/custom/mask-preview` |
| **Input source** | Known synthetic preset ID (`P-01`…`P-24`) from public seed `claims-pii-v1` | Untrusted UTF-8 request body (`<= 2,048 bytes` raw ceiling, enforced before parse) |
| **Session & Origin** | Exact `Origin` check + valid `field_visitor` cookie (`SessionAuthority`) | Exact `Origin` check + valid `field_visitor` cookie + `Cache-Control: no-store` |
| **Token vault storage** | Per-sandbox SQLite file `v1/<sandbox_id>_<generation>.db` (`STRICT`, `WAL`, `synchronous=FULL`) | **Bounded process RAM only** for `(sandbox_id, generation)`; short TTL, freed on completion/error/expiry |
| **Outbound transform** | Verified `llm.chat.v1` preset response matched by masked-input SHA-256 | Live **deterministic structured-claim rules template** (`INTAKE_RULE_V1`, *not a model run*) |
| **Audit log** | Durable hash-chained `audit_entry` table in sandbox SQLite (`vault_sha256` + `run_sha256` + external `.audit-master.key`); role-gated vault reveal | **In-memory HMAC ring only** (token counts, entity classes, ephemeral-keyed HMAC-SHA256; zero plaintext, `0` bytes `v1/<sandbox>_*` DB/WAL growth) |
| **Disk / log footprint** | Disposable sandbox SQLite excluded from backups; swept on expiry/reset | **Zero visitor bytes** in vault SQLite, request/error logs, temp files, crash/core dumps, browser storage, or backups |

## 3. Deterministic Recognizer, Bijective Escaping & Outbound Leak Gate

Primary candidate detection uses pinned `google-re2` (`re2.Options` with bounded `max_mem = 8 MiB` and zero backtracking), while `leak_gate` uses an independent linear-time `google-re2` lexical scanner (`lexical_scan.py`, `max_mem = 4 MiB`, sharing zero compiled regex objects or validator functions with `patterns.py`, capped at `<= 2,048 B` on visitor text). Visitor input never supplies patterns. Candidate spans emitted by the nine class detectors pass deterministic validators:

- **`PER` (`[PER_01]`):** Titled/inverted name grammar + claim-field anchors + Unicode NFC/NFD Latin diacritics; role-noun/stopword filter.
- **`SSN` (`[SSN_01]`):** Dashed, spaced, unspaced cued, and single-newline OCR-split `3-2-4` patterns; SSA invalid area (`000`, `666`, `900–999`), group `00`, and serial `0000` filter.
- **`CLM` (`[CLM_01]`):** `WGM-CLM-*`, `POL-*`, and 10-character policy grammars with `0/O` and `1/I` OCR-variant normalization.
- **`DOB` (`[DOB_01]`):** ISO, slash, and written-month calendar parser + `+-48`-byte birth-cue window separating DOB from loss/inspection dates.
- **`PHN` (`[PHN_01]`):** NANP 10-digit phone/fax, `+1`, dot/space variants, and optional extension suffix; excludes currency/policy digits.
- **`EMAIL` (`[EMAIL_01]`):** Practical RFC-5322 subset + single-space OCR `@` joiner; subsumes embedded `PER` surnames.
- **`ADDR` (`[ADDR_01]`):** Street-number + thoroughfare + unit + PO Box + city/state/ZIP with USPS state/ZIP-prefix check.
- **`BANK` (`[BANK_01]`):** 9-digit ABA routing + settlement account cues with exact ABA `[3, 7, 1]` mod-10 checksum verification.
- **`MED` (`[MED_01]`):** Clinical `MRN`/`ENC`/`NPI` identifiers with Luhn mod-10 verification on 10-digit clinician NPIs.

### Overlap Resolution, Escaping & Restoration

1. **Overlap resolution:** Candidate UTF-8 byte spans `[start_byte, end_byte)` sort by `(start_byte ASC, -(end_byte - start_byte) ASC, class_priority ASC)` with priority `(ADDR, EMAIL, BANK, SSN, CLM, MED, PHN, DOB, PER)`.
2. **Literal placeholder escaping:** Pre-existing substrings matching `\[(\\*)(PER|SSN|CLM|DOB|PHN|EMAIL|ADDR|BANK|MED)_([0-9]+)(\])?` escape by inserting one backslash after `[` (`[SSN_01]` -> `[\SSN_01]`), forming an unconditional bijection with `restore_outbound` even on dangling brackets.
3. **Byte-keyed vault:** Tokens number `01`, `02`, ... per class in first-seen order keyed by `(entity_class, exact_utf8_bytes)` so repeated exact mentions share one token and `restore(mask(raw)) == raw` holds byte-for-byte.
4. **Vault-canary + standalone lexical leak gate:** Blanks only exact unescaped vault tokens (`[TYPE_NN]` in `vault`) so smuggled `[TYPE_...]` literals (`[SSN_384009182]`, `[CLM_WGM-CLM-...]`, `[ADDR_...]`) remain visible as user text, folds NFKC / Unicode spaces & digits, and checks vaulted surfaces, case/NFKC-folded strings, `>= 4`-digit windows, and the standalone 9-rule lexical scanner (`422 outbound_leak_blocked`).

## 4. Containment, Lazy SQLite Ledger & Standalone Degradation

- **Systemd & nginx containment:** Dedicated user `field-pii-masking-proxy` in `field.slice` (`PrivateNetwork=yes`, `RestrictAddressFamilies=AF_UNIX`, `ProtectSystem=strict`, `ProtectHome=yes`, `PrivateTmp=yes`, `NoNewPrivileges=yes`, `LimitCORE=0`), Unix socket `/run/field/pii-masking-proxy/app.sock` (`0660`), nginx `auth_request` session validation, `limit_req`/`limit_conn` per-IP rate and concurrency caps (`429`), exact `Origin` check, and `2 KiB` RAM-only request buffering (`proxy_max_temp_file_size 0`).
- **Atomic preset SQLite ledger:** `GET` requests allocate nothing. Preset `POST` atomically initializes `v1/<sandbox_id>_<generation>.db` via temp-file + `os.replace` (`STRICT`, `WAL`, `synchronous=FULL`, `BEGIN IMMEDIATE`) with `meta`, `preset_run`, `vault_span`, and `audit_entry` (`SHA-256` link + `vault_sha256`/`run_sha256` commitments + `entry_hmac` + `meta.tail_hmac` keyed by a separate `0600` store-level `.audit-master.key` outside the sandbox DB file). Before appending any new run or reveal entry inside `BEGIN IMMEDIATE`, the store verifies the full hash/HMAC chain, `vault_span`/`preset_run` digests, and `meta.tail_hmac` anchor — refusing writes (`HTTP 409 · audit_chain_broken`) so tail truncation or row edits cannot be laundered by subsequent runs (whole-file rollback to an earlier valid snapshot is not detected without an external monotonic counter, and compromise of the host state root exposes `.audit-master.key`). Corrupt sandbox DB files are unlinked on `POST /reset` and background `sweep_expired_dbs`, while a malformed `.audit-master.key` fails closed (`HTTP 503`) without overwriting forensic evidence. `GET /audit` redacts `surface_utf8`; `POST /audit/reveal` (demo supervisor role toggle) atomically verifies vault digests and appends `vault_reveal_requested` before returning synthetic spans.
- **Synthetic corpus & bundle verification:** Public seed `claims-pii-v1` (`20260601`) generates `100` dev + `400` held-out claims + `24` disjoint UI presets across six adversarial strata, verified by an independent span/disjointness oracle, `9` rule-drop fault-injection controls, `field-kit recorded verify`, and `pii-proxy verify-bundle` (proving zero raw preset canaries in `bodies/`). Recording the `24` single-turn `Qwen3-8B` (`Q4_K_M`, `llm.chat.v1`) preset adjuster notes targets one short pass on `one 12 GB RTX 5070`, masked before `127.0.0.1` `/v1/chat/completions`.
