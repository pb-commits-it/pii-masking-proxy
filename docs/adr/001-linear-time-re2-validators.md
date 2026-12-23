# ADR 001 (D1) — Linear-time `google-re2` and deterministic checksum/cue validators

- **Status:** Accepted
- **Context:** Claims-intake proxy runs on a shared 2-core Linux host with no GPU and must process arbitrary untrusted visitor strings up to `2,048` bytes without catastrophic regex backtracking or loading multi-hundred-megabyte neural NER weights.
- **Decision:** Compile all nine entity class patterns (`PER`, `SSN`, `CLM`, `DOB`, `PHN`, `EMAIL`, `ADDR`, `BANK`, `MED`) once at startup using `google-re2` with bounded `max_mem` (`8 MiB`) and zero visitor-supplied patterns. Pair candidate spans with deterministic validators: ABA `[3, 7, 1]` mod-10 routing checksum, 10-digit clinician NPI Luhn mod-10, SSA invalid-area/group/serial exclusions, NANP telephone structure, USPS state/ZIP-prefix tables, and a `+-48`-byte birth-cue window separating `DOB` from loss dates.
- **Consequences:** Worst-case tokenization stays linear in input byte length with predictable memory footprint and auditable rule IDs.
