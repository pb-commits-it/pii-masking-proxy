# Case Study Draft · Masking Structured Insurance Identifiers to the Byte (`pii-masking-proxy`)

> **Demo · fictional client · synthetic data.** Fictional client (**Weatherglass Mutual**, regional mutual insurer, claims intake) and synthetic data (`claims-pii-v1`, `public_seed: 20260601`). Exact artifact digests are listed in [`reproducibility.md`](reproducibility.md). The 24-preset bundle is currently **`Sample data · not a model run`** (`field.example-run.v1`, `recorded: false`) with pre-replay commitments frozen in `commitments/pre-replay.json` for `Qwen3-8B` (`Q4_K_M`) on **one 12 GB RTX 5070**.

## 1. The problem

Claims adjusters at Weatherglass Mutual receive First Notice of Loss (FNOL) narratives, bodily-injury clinic extracts, repair estimates, and ACH disbursement instructions. Replacing every sensitive span with `[REDACTED]` destroys role identity across multi-party claims: when an insured, a claimant, a witness, and an attending physician all become `[REDACTED]`, a triage draft confuses parties and downstream fields cannot be restored.

Worse, naive string-replace proxies fail three concrete edge cases:
1. **Spoofed or smuggled literal placeholders:** If raw intake text already contains `[SSN_01]` or smuggles real digits inside `[SSN_384009182]`, unescaped substitution corrupts round-trip text while naive blanking lets smuggled identifiers bypass egress checks.
2. **Missed structured spans vs. clean-invoice false blocks:** An OCR-wrapped SSN (`384-\n00-9182`) missed by a primary regex leaks silently without a separate lexical gate — yet bare checksum sweeps false-block clean 9/10-digit body-shop invoices unless banking/clinical cues are required.
3. **Untrusted visitor input persistence:** Letting demo visitors test custom strings on the same code path as durable audit tables risks persisting visitor text to SQLite, logs, or crash dumps.

## 2. Architecture & privacy boundaries

Full details in [`architecture.md`](architecture.md) and [`adr/`](adr/README.md):

1. **Linear-time `google-re2` + checksum/cue validators (`D1`):** Nine typed classes (`PER`, `SSN`, `CLM`, `DOB`, `PHN`, `EMAIL`, `ADDR`, `BANK`, `MED`) run in bounded `google-re2` memory (`8 MiB`, zero backtracking) paired with ABA `[3, 7, 1]` mod-10 routing checks, 10-digit NPI Luhn mod-10, SSA invalid-area/group/serial exclusions, NANP phone checks, USPS 2-letter and full-state ZIP3 checks, and a birth-cue window separating `DOB` (through current year `>= 2026`) from loss dates.
2. **Bijective `[\TYPE_NN]` escaping & byte-keyed vaults (`D2`):** Pre-existing `[TYPE_NN]` literals escape to `[\TYPE_NN]` before tokenization, and tokens key on `(entity_class, exact_utf8_bytes)` so `restore(mask(raw)) == raw` holds byte-for-byte. Unknown or truncated outbound tokens fail closed (`HTTP 422 · restoration_token_invalid`).
3. **Vault-canary + standalone RE2 lexical leak gate (`D3`):** Blanks *only* exact unescaped vault tokens (`[TYPE_NN]` in `vault`) and runs vault-canary substring checks plus a standalone 9-rule `google-re2` lexical scanner (`lexical_scan.py`, `max_mem = 4 MiB`, zero backtracking, sharing zero compiled regex objects or validator functions with `patterns.py`; domain prefix grammars for `CLM`/`MED`/NANP are independently re-expressed) before any bundle lookup, rules step, or loopback model call.
4. **Hard split between Path A and Path B (`D4`, `D5`, `D6`):**
   - **Path A (`/presets/{id}/run`):** Synthetic presets (`P-01`..`P-24`) atomically initialize per-`(sandbox_id, generation)` `STRICT` `WAL` `synchronous=FULL` SQLite vaults with SHA-256 + `vault_sha256`/`run_sha256` + external `0600`-keyed `entry_hmac` + tail-anchored `audit_entry` chains (verifying the stored anchor inside `BEGIN IMMEDIATE` and failing closed with `HTTP 409` on tail truncation or row tampering) and audited demo supervisor reveal.
   - **Path B (`/custom/mask-preview`):** Enforces a streamed `<= 2,048`-byte ceiling before parsing (`413`), runs deterministic `INTAKE_RULE_V1` rules restoration in stack RAM (failing closed with `422` on any round-trip mismatch), sets `Cache-Control: no-store` and `LimitCORE=0`, and causes **`0` bytes** of vault SQLite/WAL growth (`sqlite_bytes_written == 0`), log output, temp files, or browser storage.

## 3. Measured in-distribution regression vs. hand-written OOD evaluation (`0` GPU required)

1. **In-distribution synthetic regression suite (`claims-pii-v1`, `n = 400` held-out claims, generator and rules by one author across split-prefixed template skeletons):**
   - **Outbound leaks:** **`0 / 400` documents (`0.0%`)**, 95% Wilson `0.00%–0.95%`; `0 / 4,075` gold spans.
   - **Span recall & precision:** **`100.0%` recall** (`4,075 / 4,075`, one-sided 95% rule-of-three lower bound `>= 99.93%` in-distribution only) and **`99.46%` precision** (`FP = 22`).
   - **Byte-exact round-trip & fault controls:** **`400 / 400` (`100.0%`)** exact input + rules round-trip; **`9 / 9` (`100.0%`)** class-drop fault controls caught.
2. **Hand-written synthetic out-of-distribution probes (`data/eval/ood-handwritten.v1.json`, `n = 62` hand-written synthetic snippets, `87` targets):**
   - **Target recall:** **`70.1%` (`61 / 87`)**; `39 / 62` (`62.9%`) snippets fully masked (`37 / 37` = `100%` on targeted cued-format regressions including multi-blank-line & `\f`/`\v` label-above-name forms, `<Role> Name` headers, pipe tables, NBSP/full-width SSNs, and `_scan.pdf` filenames, `0 / 37` leaked; `2 / 25` masked and `14 / 25` leaked on broader non-targeted synthetic formats).
   - **Independent lexical gate:** Blocks **`6 / 6` (`100%`)** smuggled `[TYPE_...]` literals (`9 / 23` unmasked OOD snippets overall) and catches **`20 / 23` (`87.0%`)** pattern-narrowing mutations over OOD inputs.
   - **Residual boundary leaks:** **`14 / 62` snippets (`22.6%`)** (`15 / 87` targets) still cross the boundary — specifically uncued/lowercase prose names (`6 / 6`), spoken/spelled-out dates & SSNs (`3 / 4`), non-US postal addresses (`2 / 4`), external carrier policy codes (`2 / 2`), and one lowercase name inside a multi-entity note (`1 / 3`).
3. **PII-free clean-claims negative suites (`data/eval/clean-negatives.v1.json`):**
   - **Author-written in-sample clean notes (`n = 40` + `2,000` random 9/10-digit invoice & substring-collision trials):** **`0 / 40` (`0.0%`, Wilson `0.0%–8.8%`)** over-masked and **`0 / 40` (`0.0%`, Wilson `0.0%–8.8%`)** false-blocked (`0 / 2,000` in-sample random-digit trials).
   - **Cue-word homonym & Title-Case role-phrase clean traps (`n = 30` notes: `27` untuned traps + `3` section-heading items that informed non-name alignment, plus `2,400` untuned random-digit trials, e.g. `"Tin roof..."`, `"Routing to..."`, `"Claimant Services Desk..."`, `"role\nUrgent Care Visit"`, `"| Driver | Vehicle Make |"`, `"Provider tax file..."`):** **`16 / 30` (`53.3%`, Wilson `36.1%–69.8%`)** over-masked and **`6 / 30` (`20.0%`, Wilson `9.5%–37.3%`)** fail-closed (`422`) false-blocked (`388 / 1,200` = `32.3%` on 9-digit homonym random trials, `0 / 1,200` on 10-digit, `12 / 2,400` over-masked).

## 4. Known limits & recording boundary

Deterministic `google-re2` + lexical cues mask structured US claim identifiers in linear time (`0 / 40` = `0.0%`, Wilson `0.0%–8.8%` false blocks on the author-written in-sample clean set; `6 / 30` = `20.0%` fail-closed `422` false blocks and `16 / 30` = `53.3%` over-masks on cue-word homonym & Title-Case clean traps), while remaining unable to replace statistical NER on uncued lowercase free prose, spoken words, CSV/HTML markup, or international postal formats. `src/pii_proxy/record/runner.py` masks, runs `leak_gate`, and bypasses ambient HTTP proxies (`ProxyHandler({})`) before calling `127.0.0.1` `/v1/chat/completions` on **one 12 GB RTX 5070**.
