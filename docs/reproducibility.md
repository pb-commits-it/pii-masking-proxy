# Reproducibility & Artifact Digests (`pii-masking-proxy`)

All deterministic digests below are verified offline (`0` GPU, `0` network) by `./scripts/verify.sh`.

## Pinned Artifact SHA-256 Digests

- **Synthetic corpus (`data/claims-pii-v1/manifest.json`):**
  - Public seed: `claims-pii-v1` (`20260601`)
  - Manifest SHA-256: `9862bcec4b10179d46d9bf4cf1bcdee1944cdcbb6bf2ec046a764607ba436261`
- **400-claim in-distribution regression report (`data/claims-pii-v1/benchmark-held-out.v1.json`):**
  - `deterministic_core_sha256`: `ef94d0a8f0ab04bfef21c7db1764662c15f1a41c50debf41cd0e965583c8d764`
- **62-item hand-written OOD + 40 in-sample / 30 cue-homonym clean-negative report (`data/eval/ood-eval-report.v1.json`):**
  - `report_sha256`: `850060653a1d1ada5d05532db18f9022307b792313d1226fc139a668265b8dc8`
- **24-preset standalone sample bundle (`bundles/latest.json` -> `field.example-run.v1`, `recorded: false`):**
  - `manifest_sha256`: `004b7cd210f7f216df4b60c41f76551ff1b46b28ca4eba506b355487d965adac`

## Individual Verification Commands

```sh
export UV_PYTHON_INSTALL_DIR="$PWD/.toolchain/python"
uv run --locked pii-proxy corpus --check
uv run --locked pii-proxy fault-controls --check
uv run --locked pii-proxy eval --split held-out --check
uv run --locked pii-proxy eval-ood --check
uv run --locked pii-proxy commitments --check
uv run --locked pii-proxy export-walkthrough --check
uv run --locked field-kit recorded verify bundles/004b7cd210f7f216df4b60c41f76551ff1b46b28ca4eba506b355487d965adac/manifest.json
uv run --locked pii-proxy verify-bundle bundles/004b7cd210f7f216df4b60c41f76551ff1b46b28ca4eba506b355487d965adac/manifest.json
npm run check
npm run verify:ui
```
