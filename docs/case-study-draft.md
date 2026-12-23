# Case Study Draft · Masking Insurance Identifiers to the Byte (`pii-masking-proxy`)

> **Demo · fictional client · synthetic data.** Fictional client (**Weatherglass Mutual**, regional mutual insurer, claims intake) and 100% synthetic data (`claims-pii-v1`, `public_seed: 20260601`). The `400`-claim CPU benchmark is measured and verified offline (`78b5ce6dd6a688bff5a20ce9a72257869c33d2a03206460b0c969fc47295a4bb`). The `24`-preset bundle (`70f1d8a400c5d1474760f7d64ae2f0b650183e093e8916b36f231a52b203e4bf`) is currently **`Sample data · not a model run`** (`field.example-run.v1`, `recorded: false`) with pre-replay commitments frozen in `commitments/pre-replay.json` for `Qwen3-8B` (`Q4_K_M`) on **one 12 GB RTX 5070**.

## 1. The problem

Claims adjusters at Weatherglass Mutual receive messy First Notice of Loss (FNOL) narratives, bodily-injury clinic extracts, repair estimates, and ACH disbursement instructions. Replacing every sensitive span with `[REDACTED]` destroys role identity across multi-party claims: when an insured, a claimant, a witness, and an attending physician all become `[REDACTED]`, a triage draft confuses parties and downstream fields cannot be restored.

Worse, naive string-replace proxies fail three production edge cases:
1. **Spoofed literal placeholders:** If raw intake text already contains `[SSN_01]`, unescaped substitution either leaks a vaulted SSN into the wrong slot or corrupts round-trip text.
2. **Silent missed spans:** An OCR-wrapped SSN (`384-\n00-9182`) or spaced email (`adjuster @clinic.invalid`) missed by a primary regex crosses the model boundary silently unless an independent outbound gate halts egress.
3. **Untrusted visitor input persistence:** Letting demo visitors test custom strings on the same code path as durable audit tables risks persisting real personal data to SQLite, logs, or crash dumps.

## 2. Architecture & privacy boundaries

Full details in [`architecture.md`](architecture.md) and [`adr/`](adr/README.md):

1. **Linear-time `google-re2` + checksum/cue validators (`D1`):** Nine typed classes (`PER`, `SSN`, `CLM`, `DOB`, `PHN`, `EMAIL`, `ADDR`, `BANK`, `MED`) run in bounded `google-re2` memory (`8 MiB`, zero backtracking) paired with ABA `[3, 7, 1]` mod-10 routing verification, 10-digit clinician NPI Luhn mod-10, SSA invalid-area/group/serial exclusions, NANP phone checks, USPS state/ZIP3 checks, and a `+-48`-byte birth-cue window separating `DOB` from loss dates.
2. **Bijective `[\TYPE_NN]` escaping & byte-keyed vaults (`D2`):** Pre-existing `[TYPE_NN]` literals escape to `[\TYPE_NN]` before tokenization, and tokens key on `(entity_class, exact_utf8_bytes)` so repeated mentions share `[PER_01]` while `restore(mask(raw)) == raw` holds byte-for-byte across NFC and NFD Unicode strings. Unknown or truncated outbound tokens fail closed (`HTTP 422 · restoration_token_invalid`).
3. **Dual-canary fail-closed outbound leak gate (`D3`):** Scans unescaped outbound bytes for vaulted UTF-8 surfaces, NFKC case-folded names/emails/addresses, `>= 4`-digit contiguous numeric blocks, and an independent 16-rule secondary residual detector before any bundle lookup, rules step, or loopback model call.
4. **Hard split between Path A and Path B (`D4`, `D5`, `D6`):**
   - **Path A (`/presets/{id}/run`):** Known synthetic presets (`P-01`..`P-24`) lazily allocate per-`(sandbox_id, generation)` `STRICT` `WAL` `synchronous=FULL` SQLite vaults with append-only SHA-256 hash-chained `audit_entry` rows and audited supervisor reveal.
   - **Path B (`/custom/mask-preview`):** Enforces a streamed `<= 2,048`-byte ceiling before parsing (`413`), runs live deterministic `INTAKE_RULE_V1` rules restoration in stack RAM, sets `Cache-Control: no-store` and `LimitCORE=0`, records only counts and ephemeral-keyed HMACs in a bounded RAM ring, and writes **`0` bytes** to SQLite, logs, temp files, or browser storage.

## 3. Measured 400-claim benchmark & fault controls (`0` GPU required)

Generated deterministically from `claims-pii-v1` (`9862bcec4b10179d46d9bf4cf1bcdee1944cdcbb6bf2ec046a764607ba436261`: `100` dev + `400` held-out + `24` presets across six adversarial strata, verified disjoint across splits and template families by `oracle.py`):

- **Outbound leaks:** **`0 / 400` (`0.0%`)**, 95% Wilson interval `0.00%–0.95%`.
- **Byte-exact input round-trip:** **`400 / 400` (`100.0%`)**, 95% Wilson interval `99.05%–100.00%`.
- **Fault-injection controls (`CLM-FAULT-01`..`09`):** **`9 / 9` (`100.0%`)** mutated rule-drop runs blocked fail-closed (`HTTP 422 · outbound_leak_blocked`, `0` bytes across boundary) and flagged by the independent benchmark leak scorer.
- **Span recall & precision (`4,075` gold spans):** **`100.0%` recall** (`FN = 0`) and **`99.46%` precision** (`FP = 22`, 95% cluster-bootstrap `99.24%–99.66%`; `F1 = 99.73%`), with single-worker CPU latency **`p50 0.94 ms` / `p95 1.11 ms` / `p99 1.17 ms`**.

| Stratum (`n = 400` held-out) | Claims | Gold (`TP`) | `FP` | `FN` | Precision | Recall | Outbound Leaks |
|---|---:|---:|---:|---:|---:|---:|---:|
| Structured FNOL intake | `80` | `800` | `5` | `0` | `99.38%` | `100.0%` | `0` |
| Repeated coreference & multi-party | `75` | `825` | `4` | `0` | `99.52%` | `100.0%` | `0` |
| OCR noise & line-wrap splits | `70` | `700` | `4` | `0` | `99.43%` | `100.0%` | `0` |
| Overlapping & nested spans | `65` | `650` | `4` | `0` | `99.39%` | `100.0%` | `0` |
| Medical & ACH attachments | `60` | `600` | `3` | `0` | `99.50%` | `100.0%` | `0` |
| Literal brackets & Unicode | `50` | `500` | `2` | `0` | `99.60%` | `100.0%` | `0` |

## 4. Recording boundary & standalone walkthrough

`src/pii_proxy/record/runner.py` masks and runs `leak_gate` *before* sending `chat.request.v1` requests to `127.0.0.1` `/v1/chat/completions`, guaranteeing that zero synthetic PII ever enters `bodies/<sha256>` when recording `Qwen3-8B` (`Q4_K_M`) on **one 12 GB RTX 5070** (`~16,000` prompt + `~8,400` completion tokens across `24` presets). When the live sandbox socket is offline, the Preact workbench displays `Live sandbox unavailable · browsing sample preset walkthroughs`, verifies SHA-256 digests in WebCrypto, and disables live mutations fail-closed.

## 5. Reproduce every check locally

```sh
./scripts/setup.sh fullstack
./scripts/verify.sh
npm run build && npm run verify:ui
./scripts/walkthrough.sh --check
```
