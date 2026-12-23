# `pii-masking-proxy`

> **Demo · fictional client · synthetic data.** Weatherglass Mutual is a fictional regional mutual insurer created for this engineering portfolio. Every First Notice of Loss (FNOL) narrative, person name, SSN, policy/claim ID, birth date, phone number, email address, street address, medical record number, and routing/account number in this repository is synthetic (`claims-pii-v1`).

Naive irreversible redaction (`[REDACTED]`) breaks multi-party insurance claims: when an insured, a third-party driver, a witness, and a treating physician all collapse into `[REDACTED]`, downstream claim fields cannot be populated. `pii-masking-proxy` places a linear-time (`google-re2`), bijective typed-placeholder boundary around model calls, enforces a fail-closed dual-canary outbound leak gate (`HTTP 422 · outbound_leak_blocked`), restores exact UTF-8 byte spans inside the trust zone, and strictly separates synthetic preset SQLite hash-chained auditing from ephemeral `<= 2,048`-byte RAM-only custom visitor processing.

**Deployment & bundle status:** Public demo deployment on field.drbee.me is pending cutover; nothing is live on the internet yet. The `400`-claim CPU `google-re2` leak/precision/recall/restoration benchmark is measured and verified offline (`0` GPU required). Pre-replay commitments (`commitments/pre-replay.json`) are frozen for recording the `24` single-turn `Qwen3-8B` (`Q4_K_M`, `llm.chat.v1`) preset adjuster drafts on **one 12 GB RTX 5070**; until that recording pass lands, `bundles/latest.json` ships the verified `24`-preset standalone sample bundle (`field.example-run.v1`, `recorded: false`), labelled **`Sample data · not a model run`** across the workbench and CLI.

![Architecture diagram](docs/architecture.svg)

## Held-out benchmark results (`n = 400` synthetic claims, `0` GPU required)

Every number below is recomputed deterministically from public seed `claims-pii-v1` (`public_seed: 20260601`, corpus manifest SHA-256 `9862bcec4b10179d46d9bf4cf1bcdee1944cdcbb6bf2ec046a764607ba436261`) by `uv run pii-proxy eval --split held-out --check` (`deterministic_core_sha256`: `78b5ce6dd6a688bff5a20ce9a72257869c33d2a03206460b0c969fc47295a4bb`):

| Gate / Metric | Measured Result (`n = 400` held-out) | 95% Confidence Interval | Method |
|---|---:|---:|---|
| **Outbound PII Leak Count (Pass Bar: `0`)** | **`0 / 400` (`0.0%`)** | `0.00%–0.95%` | Wilson score (`z = 1.96`) |
| **Document Zero-Leak Pass Rate** | **`400 / 400` (`100.0%`)** | `99.05%–100.00%` | Wilson score |
| **Input Byte-Exact Round-Trip (`restore(mask(b)) == b`)** | **`400 / 400` (`100.0%`)** | `99.05%–100.00%` | Exact UTF-8 + SHA-256 |
| **Rule-Drop Fault-Injection Controls (`CLM-FAULT-01`..`09`)** | **`9 / 9` (`100.0%` blocked)** | — | CI control gate (`HTTP 422`) |
| **Micro Span Recall (`4,075` gold spans)** | **`100.0%` (`4,075 / 4,075`, `FN = 0`)** | `100.00%–100.00%` | 10,000-resample cluster bootstrap |
| **Micro Span Precision (`4,097` predicted spans)** | **`99.46%` (`4,075 / 4,097`, `FP = 22`)** | `99.24%–99.66%` | 10,000-resample cluster bootstrap |
| **Micro Span F1** | **`99.73%`** | `99.62%–99.83%` | 10,000-resample cluster bootstrap |
| **Single-Worker CPU Latency (mask + gate + rules + restore)** | **`p50 0.94 ms` · `p95 1.11 ms` · `p99 1.17 ms`** | — | `google-re2` (`max_mem = 8 MiB`) |

### Per-class precision, recall, and validators (`n = 400` held-out)

| Token | Class | Deterministic `google-re2` + Checksum / Cue Validator | Gold (`TP`) | `FP` | `FN` | Precision | Recall |
|---|---|---|---:|---:|---:|---:|---:|
| `[PER_01]` | Person name | Titled/inverted/role-anchored UTF-8 + NFC/NFD diacritics + stopword filter | `875` | `8` | `0` | `99.09%` | `100.0%` |
| `[SSN_01]` | Social Security / TIN | Dashed, spaced, cued, & newline-split `3-2-4` + SSA invalid-area/group/serial filter | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[CLM_01]` | Claim & policy ID | `WGM-CLM-*`, `POL-*`, legacy keys with OCR `0/O` & `1/I` normalization | `400` | `14` | `0` | `96.62%` | `100.0%` |
| `[DOB_01]` | Date of birth | Multi-format calendar parser + `+-48`-byte birth cue separating loss dates | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[PHN_01]` | Telephone & fax | NANP `NPA`/`NXX` structure check excluding currency and policy numbers | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[EMAIL_01]` | Email address | Practical RFC-5322 subset + OCR `@` space joiner; subsumes nested `PER` | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[ADDR_01]` | Street address | Street/PO-Box + unit + multi-word city + USPS state/ZIP3 table check | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[BANK_01]` | Bank routing & account | 9-digit routing + account cues with exact ABA `[3, 7, 1]` mod-10 checksum | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[MED_01]` | Medical / chart ID | Clinical `MRN`/`ENC` prefixes + 10-digit clinician NPI Luhn mod-10 check | `400` | `0` | `0` | `100.0%` | `100.0%` |

Because tokenization is bijective (`[SSN_01]` literals in raw input escape to `[\SSN_01]` and vault tokens key on `(entity_class, exact_utf8_bytes)`), the `22` conservative false-positive masks on lookalike internal form codes (`POL-FORM-*`) and eponymous clinical protocol titles (`Dr. Harvey Cushing`) restore **100% byte-for-byte** (`400 / 400`) without corrupting downstream text.

## Two strictly separated runtime paths

| Property | Path A · Synthetic preset claims (`P-01`..`P-24`) | Path B · Visitor custom text |
|---|---|---|
| **Endpoint** | `POST /claims/pii-masking-proxy/api/v1/presets/{id}/run` | `POST /claims/pii-masking-proxy/api/v1/custom/mask-preview` |
| **Input ceiling** | Known synthetic preset from `claims-pii-v1` | `<= 2,048 bytes` raw UTF-8 enforced **before parsing** (`413`) |
| **Vault storage** | Lazy per-`(sandbox_id, gen)` SQLite (`STRICT`, `WAL`, `FULL`) | Request-stack RAM only; `0` SQLite files |
| **Outbound step** | Verified `llm.chat.v1` bundle (`70f1d8a400c5d1474760f7d64ae2f0b650183e093e8916b36f231a52b203e4bf` sample) | Deterministic `INTAKE_RULE_V1` rules template (*not a model run*) |
| **Audit trail** | Append-only SHA-256 `audit_entry` chain + audited supervisor reveal | Bounded RAM ephemeral-keyed HMAC ring (`Cache-Control: no-store`, `LimitCORE=0`) |
| **Disk / log bytes** | Disposable sandbox SQLite swept on reset/expiry | **`0` bytes** in SQLite, logs, temp files, crash dumps, or browser storage |

## Quick start & offline verification (standalone, zero sibling repos)

```sh
./scripts/setup.sh fullstack
./scripts/verify.sh

# Individual checks run by scripts/verify.sh:
uv run --locked pii-proxy corpus --check
uv run --locked pii-proxy fault-controls --check
uv run --locked pii-proxy eval --split held-out --check
uv run --locked pii-proxy commitments --check
uv run --locked field-kit recorded verify bundles/70f1d8a400c5d1474760f7d64ae2f0b650183e093e8916b36f231a52b203e4bf/manifest.json
uv run --locked pii-proxy verify-bundle bundles/70f1d8a400c5d1474760f7d64ae2f0b650183e093e8916b36f231a52b203e4bf/manifest.json

# Launch standalone loopback sandbox on http://localhost:8706/claims/pii-masking-proxy/ (cleans temp state on exit):
./scripts/walkthrough.sh
```

## Documentation & licence

- Architecture specification & diagram: [`docs/architecture.md`](docs/architecture.md), [`docs/architecture.svg`](docs/architecture.svg)
- Architectural Decision Records (`D1`–`D9`): [`docs/adr/`](docs/adr/README.md)
- Case study draft: [`docs/case-study-draft.md`](docs/case-study-draft.md)
- Licence: MIT (`LICENSE`); subset OFL-1.1 fonts carry their licences alongside them and are digest-bound in `.field/binaries.json`.
