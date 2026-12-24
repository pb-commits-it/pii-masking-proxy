# `pii-masking-proxy`

> **Demo · fictional client · synthetic data.** Weatherglass Mutual is a fictional regional mutual insurer created for this engineering portfolio. Every First Notice of Loss (FNOL) narrative, person name, SSN, policy ID, birth date, phone number, email address, street address, medical record number, and routing/account number in this repository is synthetic and deterministically generated from public seed `claims-pii-v1`.

Irreversible redaction (`[REDACTED]`) breaks multi-party insurance claims: when an insured, a witness, and a treating physician all become `[REDACTED]`, an assistant draft mixes up roles and downstream claim fields cannot be restored. `pii-masking-proxy` replaces structured US claim identifiers with bijective typed tokens before the model boundary, checks outbound payloads with an independent NFKC-folding lexical gate, and restores exact UTF-8 byte spans on return:

```text
Raw FNOL:  Insured Elena V. Marlowe (SSN 384-00-9182) wrote "[SSN_01]" in remarks on WGM-CLM-2026-08419.
Masked:    Insured [PER_01] (SSN [SSN_01]) wrote "[\SSN_01]" in remarks on [CLM_01].
Restored:  Insured Elena V. Marlowe (SSN 384-00-9182) wrote "[SSN_01]" in remarks on WGM-CLM-2026-08419.
```

**Deployment & bundle status:** Public demo deployment on field.drbee.me is pending cutover; nothing is live on the internet yet. Pre-replay commitments (`commitments/pre-replay.json`) are frozen for recording the 24 single-turn `Qwen3-8B` (`Q4_K_M`, `llm.chat.v1`) preset drafts on **one 12 GB RTX 5070**. Until that recording pass runs, `bundles/latest.json` ships the verified 24-preset sample bundle (`field.example-run.v1`, `recorded: false`), labelled **`Sample data · not a model run`** across the workbench and CLI. The committed `bundles/` directory totals `144,707 B` (`141.3 KiB` across `60` regular files: `144,091 B` under `bundles/<manifest-sha256>/` plus `616 B` in `bundles/latest.json`, measured as the sum of regular-file byte sizes under `bundles/`).

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/architecture-dark.svg">
  <source media="(prefers-color-scheme: light)" srcset="docs/architecture.svg">
  <img alt="pii-masking-proxy split-boundary architecture diagram" src="docs/architecture.svg" width="100%">
</picture>

<!-- ![Architecture diagram](docs/architecture.svg) -->

## Quickstart

**Prerequisites:** `uv` (`>=0.9.26,<0.11.0`), Node.js `24.8.0`, and `npm` `11.6.0` (macOS `arm64` or Linux `x86_64`).

```sh
./scripts/setup.sh fullstack
./scripts/verify.sh

# When running individual `uv run --locked ...` CLI commands outside scripts/:
export UV_PYTHON_INSTALL_DIR="$PWD/.toolchain/python"

# Launch standalone loopback sandbox on http://localhost:8706/claims/pii-masking-proxy/ (cleans temp state on exit):
./scripts/walkthrough.sh
```

`scripts/setup.sh` installs the pinned Python runtime under `.toolchain/` and project dependencies without modifying your Git identity, signing settings, or `core.hooksPath` (repository maintainers opt in explicitly via `./scripts/maintainer-setup.sh`, and optional local recording host guards live in gitignored `host-guard.local.toml` — see `host-guard.example.toml`).

## Verification

```sh
./scripts/verify.sh && ./scripts/security.sh
```

- `./scripts/verify.sh` provisions the pinned Python + Node toolchain if needed, runs `uv lock --check`, `ruff` lint/format, `mypy`, `field-kit fault-audit` + `readme-lint`, `pytest`, deterministic corpus/fault-control/held-out/OOD/commitment/bundle digest checks, `npm run check` (`eslint`, `tsc`, `vitest`, Vite + SSR prerender build), `./scripts/walkthrough.sh --check`, and `uv build --no-sources`.
- `./scripts/security.sh` installs SHA-256-pinned `gitleaks`, runs `gitleaks git` and `gitleaks dir`, runs `pip-audit` against locked project and font requirements, and runs `npm audit --omit=dev --audit-level=high`.
- Browser UI + accessibility + Lighthouse verification: `npm run verify:ui` (after `npm run build`).
- Runtime loopback isolation: after install (`./scripts/setup.sh fullstack && npm run build`), `./scripts/walkthrough.sh --check` binds `127.0.0.1` only and passes inside `docker run --rm --network none` (no outbound calls at runtime).

## Results

Because scoring regex rules solely against a template generator or clean notes by the same author overstates general accuracy, `scripts/verify.sh` runs **four separate CPU evaluations** (`0` GPU required; exact artifact SHA-256 digests in [`docs/reproducibility.md`](docs/reproducibility.md)):

| Evaluation Suite | Sample Size & Construction | Span / Target Recall (95% CI) | Precision / Over-Mask | Gate Blocks (`422`) | Outbound Boundary Leaks | Reproducing Command |
|---|---|---:|---:|---:|---:|---|
| **1. In-distribution synthetic regression** | `n = 400` held-out of `500` claims (`100` dev, `6` strata, `4,075` spans; generator & rules by one author) | **`100.0%`** (rule-of-3 `>= 99.93%` in-dist) | **`99.46%`** (`99.24%–99.66%`, `FP = 22`) | `0 / 400` (`9 / 9` fault controls caught) | **`0 / 400` docs** (Wilson `0.00%–0.95%`) | `uv run --locked pii-proxy eval --split held-out --check` |
| **2. Hand-written synthetic OOD probes** | `n = 62` snippets (`37` targeted cued regressions + `25` non-targeted OOD; `87` targets) | **`70.1%`** (`61 / 87`; Wilson `59.8%–78.7%`) | — | `9 / 62` (`9 / 23` unmasked; `6 / 6` smuggled) | **`14 / 62` snippets (`22.6%`)** (`15 / 87` targets) | `uv run --locked pii-proxy eval-ood --check` |
| **3a. Clean negatives (author-written, in-sample)** | `n = 40` notes + `2,000` in-sample random-digit trials (`waiting`, `hotel`, `recall`, invoices) | — | **`0 / 40` (`0.0%`, Wilson `0.0%–8.8%`)** | **`0 / 40` (`0.0%`, Wilson `0.0%–8.8%`)**; `0 / 2,000` in-sample | — | `uv run --locked pii-proxy eval-ood --check` |
| **3b. Cue-homonym & Title-Case clean traps** | `n = 30` notes (`27` untuned + `3` heading-aligned) + `2,400` homonym trials | — | **`16 / 30` (`53.3%`, Wilson `36.1%–69.8%`)** over-masked | **`6 / 30` (`20.0%`, Wilson `9.5%–37.3%`)**; `388 / 1,200` (`32.3%`) 9d | — | `uv run --locked pii-proxy eval-ood --check` |

- **Byte-exact round-trip (`restore(mask(b)) == b`):** **`400 / 400` (`100.0%`)** on held-out synthetic claims and **`62 / 62` (`100.0%`)** on hand-written OOD snippets (including NBSP, full-width Unicode digits, `\f`/`\v`/Unicode line separators, and zero-width format characters). Unknown or truncated outbound tokens fail closed (`HTTP 422 · restoration_token_invalid`).
- **Out-of-distribution breakdown:** On the `37` targeted cued-format regressions (`McDonald`, `O'Sullivan`, `ALL-CAPS` form fields, multi-blank-line & `\f`/`\v` label-above-name forms, `<Role> Name` headers, pipe tables, `Dr` without dot, comma-after-cue, `2026` infant DOBs, spaced/dotted/en-dash/NBSP/full-width/`/`/`_` SSNs, `_scan.pdf` adjacent identifiers, `MR#`/`Med Rec No.`, full US state names), **`37 / 37` (`100%`)** are fully masked (`0 / 37` leaked). On the remaining `25` broader non-targeted synthetic OOD snippets, `2 / 25` are fully masked, `9 / 25` are gate-blocked (`9 / 23` unmasked overall, including `6 / 6` smuggled `[TYPE_...]` literals), and **`14 / 25` leak**. Dropping primary sub-rules across masked OOD items is caught **`20 / 23` (`87.0%`)** by `lexical_scan.py` (which shares zero compiled regex objects or validator functions with `patterns.py`; domain prefix grammars for `CLM`/`MED`/NANP are independently re-expressed).

### In-distribution per-class regression table (`claims-pii-v1`, `n = 400`)

| Token | Class | Deterministic `google-re2` + Checksum / Cue Validator | Gold (`TP`) | `FP` | `FN` | Precision | Recall |
|---|---|---|---:|---:|---:|---:|---:|
| `[PER_01]` | Person name | Cued/titled/inverted/ALL-CAPS UTF-8 (`Mc`/`O'`, NFC/NFD) + stopword filter | `875` | `8` | `0` | `99.09%` | `100.0%` |
| `[SSN_01]` | Social Security / TIN | Dashed, spaced, dotted, en-dash, NBSP/full-width, cued & fax-split `3-2-4` + SSA filter | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[CLM_01]` | Claim & policy ID | `WGM-CLM-*`, `POL-*`, legacy keys with OCR `0/O` & `1/I` + underscore-safe boundaries | `400` | `14` | `0` | `96.62%` | `100.0%` |
| `[DOB_01]` | Date of birth | ISO, slash/dash, 2-digit & written calendar parser (through current year) + birth cue | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[PHN_01]` | Telephone & fax | NANP 10-digit + adjacent-cued unseparated phone; excludes currency and policy digits | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[EMAIL_01]` | Email address | RFC-5322 subset + Unicode local-part + OCR `@` joiner; subsumes nested `PER` | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[ADDR_01]` | Street address | US street/PO-Box + full/2-letter USPS state + ZIP3 check + cued street line | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[BANK_01]` | Bank routing & account | Banking-cued 9-digit ABA `[3, 7, 1]` mod-10 routing + settlement account cues | `400` | `0` | `0` | `100.0%` | `100.0%` |
| `[MED_01]` | Medical / chart ID | `MRN`/`MR#`/`Med Rec`/`ENC` prefixes + clinician-cued 10-digit NPI Luhn check | `400` | `0` | `0` | `100.0%` | `100.0%` |

## Two strictly separated runtime paths

| Property | Path A · Synthetic preset claims (`P-01`..`P-24`) | Path B · Visitor custom text |
|---|---|---|
| **Endpoint** | `POST /claims/pii-masking-proxy/api/v1/presets/{id}/run` | `POST /claims/pii-masking-proxy/api/v1/custom/mask-preview` |
| **Input ceiling** | Synthetic preset from `claims-pii-v1` | `<= 2,048 bytes` raw UTF-8 enforced **before parsing** (`413`) |
| **Vault storage** | Atomic per-`(sandbox_id, gen)` SQLite (`STRICT`, `WAL`, `FULL`) | Request-stack RAM only; `0` bytes `v1/<sandbox>_*` DB/WAL growth |
| **Outbound step** | Verified `llm.chat.v1` preset bundle (`field.example-run.v1` sample) | Deterministic `INTAKE_RULE_V1` rules template (*not a model run*) |
| **Audit trail** | SHA-256 + `vault_sha256` + external `0600`-keyed `entry_hmac` & `tail_hmac` (refuses appends with `409` on truncation) | Bounded RAM ephemeral-keyed HMAC ring (`Cache-Control: no-store`, `LimitCORE=0`) |
| **Disk / log bytes** | Disposable sandbox SQLite swept on reset/expiry (including corrupt DB cleanup) | **`0` visitor bytes** in vault SQLite, logs, temp files, crash dumps, or browser storage |

## Limits

1. **Synthetic single-author corpus:** `claims-pii-v1` inputs and reference spans share one author's rules, so `100.0%` recall (`0 / 400` leaks) is an in-distribution regression check rather than a production recall estimate.
2. **No statistical NER — uncued names leak (`6 / 6` OOD) and Title-Case role phrases false-fire:** Without a recognized role/title cue (`:`/`=`/`-`/`|`/`,`/whitespace/line breaks), free-text names (`"Spoke with Jamal Washington"`), lowercase names (`"maria gonzalez"`), initial-plus-surname (`"Insured E. Marlowe"`), colon-less inline `"Name Maria Lopez"`, parenthetical cue qualifiers (`"Name (print):"`), and semicolon/CSV/HTML-cell delimiters (`"Claimant;..."`, `"Claimant,Maria Lopez"`, `<td>Claimant</td><td>...</td>`) pass unmasked, while Title-Case noun phrases, `role\nHeading` lines, placeholder values (`"Not Provided"`), or pipe-table header cells (`"| Driver | Vehicle Make |"`) after role words may be over-masked as `[PER_01]` or blocked (`422`). Production use over free-form notes requires pairing deterministic rules with a statistical NER model.
3. **Spoken, non-US, external-carrier, and uncommon separator formats leak:** Dates or SSNs written in words (`3 / 4` OOD items), non-US postal addresses (`2 / 4`), external carrier policy IDs (`2 / 2`), dotted or compact DOBs (`04.03.1971`, `1971/03/04`, `19710304`), SSNs with `:`/`~`/`*`/`,` separators or single-digit spacing (`3 8 4 ...`), phones with `/` or `_` or bare `"Call 4145550193"`, lowercase/space-separated claim IDs (`wgm-clm-...`), uncued ZIP-less street addresses (`"lives at 12 Oak St, Madison WI"`), and `(at)`/`[at]` emails bypass US numeric/prefix rules (`POL-FORM-*` form codes are also over-masked by the `POL-*` prefix rule).
4. **Heuristic leak gate & cue-word homonym false blocks:** Primary detection (`max_mem = 8 MiB`) and the independent 9-rule NFKC-folding `leak_gate` (`lexical_scan.py`, `max_mem = 4 MiB`, `<= 2 KiB` visitor ceiling, offloaded via `asyncio.to_thread`) both compile with linear-time `google-re2` (zero backtracking, `< 15 ms` worst-case CPU on Linux `x86_64` CPython `3.12.12` at `2 KiB`). On the author-written **in-sample** clean set (`n = 40` + `2,000` invoice/substring trials), false blocks are `0 / 40` (`0.0%`, Wilson `0.0%–8.8%`; `0 / 2,000`). On **cue-word homonym & Title-Case clean traps** (`n = 30` notes: `27` untuned traps + `3` section-heading items that informed non-name alignment, plus `2,400` untuned random-digit trials — e.g., `"Tin roof..."` near a 9-digit number, verb `"Routing to..."` near an ABA-checksum number, `"Account ..."`, `"Provider tax file..."`, `"Phone: ..."`, `"role\nUrgent Care Visit"`, `"| Driver | Vehicle Make |"`), the gate fails closed (`422`) on **`6 / 30` (`20.0%`, Wilson `9.5%–37.3%`)** notes (`388 / 1,200` = `32.3%` of 9-digit homonym trials) and the masker over-masks **`16 / 30` (`53.3%`)** notes (`12 / 2,400` homonym trials).
5. **Planned GPU stage, SQLite rollback & host-dependent timings:** `POST /audit/reveal` is an audited demo supervisor toggle, whole-file SQLite rollback to an earlier valid snapshot requires an external monotonic counter to detect, preset drafts currently replay sample data (`field.example-run.v1`, `recorded: false`) until the planned `Qwen3-8B` pass on **one 12 GB RTX 5070** runs, and single-worker CPU latency (~`0.6–1.5 ms` p50, `~1.2–12 ms` p99 on Linux `x86_64` CPython `3.12.12`) depends on host load.

## Documentation & licence

- Artifact digests & offline reproduction commands: [`docs/reproducibility.md`](docs/reproducibility.md)
- Architecture specification & diagrams: [`docs/architecture.md`](docs/architecture.md), [`docs/architecture.svg`](docs/architecture.svg) (light), [`docs/architecture-dark.svg`](docs/architecture-dark.svg) (dark)
- Architectural Decision Records (`D1`–`D9`): [`docs/adr/`](docs/adr/README.md)
- Case study draft: [`docs/case-study-draft.md`](docs/case-study-draft.md)
- Version & licence: `v0.1.0`, MIT (`LICENSE`); subset OFL-1.1 fonts carry their licences alongside them and are digest-bound in `.field/binaries.json`.
