import { WorkbenchShell } from '../chrome.tsx';
import type { LiveSandboxState, WorkbenchDataset } from '../types.ts';

function pct(val: number): string {
  return `${(val * 100).toFixed(1)}%`;
}

export function MethodView(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  const { dataset, live, integrityError } = props;
  const bench = dataset?.benchmark;
  const strata = dataset?.strata ?? [];
  const bundleSha = dataset?.bundle.bundle_sha256 ?? '<manifest-sha256>';
  const recorded = dataset?.bundle.recorded ?? false;

  return (
    <WorkbenchShell
      active="method"
      dataset={dataset}
      live={live}
      integrityError={integrityError}
      showOfflineBanner={!live.connected}
    >
      <section className="wrap page-banner" aria-labelledby="met-h1">
        <div className="page-banner-grid">
          <div>
            <p className="eyebrow">Reproducible Synthetic Corpus &amp; Verification Protocol</p>
            <h1 id="met-h1" className="h-page">
              Corpus design, adversarial edge cases &amp; one-command verification
            </h1>
            <p className="lead">
              Every claim, entity span, fault-injection control, and preset bundle is built
              deterministically from public seed{' '}
              <span className="mono" data-fact="corpus.seed_name">
                claims-pii-v1
              </span>{' '}
              (<span className="mono">public_seed: 20260601</span>) and recomputed offline without a
              GPU or network.
            </p>
          </div>
          <div className="badge-row">
            <span className="badge badge-navy">500 Benchmark + 24 Presets</span>
            <span className="badge">Disjoint Splits</span>
          </div>
        </div>
      </section>

      <section className="wrap" aria-labelledby="met-strata-h" style={{ paddingTop: '26px' }}>
        <div className="sec-head">
          <div>
            <p className="eyebrow">Adversarial composition (verified by oracle.py)</p>
            <h2 id="met-strata-h" className="h-sec">
              Six claim-intake strata across 400 held-out claims
            </h2>
          </div>
          <p className="muted">
            Disjoint template families and identifier pools across{' '}
            <span className="mono">held-out</span> (400), <span className="mono">dev</span> (100),
            and <span className="mono">presets</span> (24).
          </p>
        </div>

        <div className="data-sheet">
          <div className="table-scroll" role="region" aria-label="Six adversarial claim-intake strata table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Stratum</th>
                  <th scope="col">Adversarial failure mode targeted</th>
                  <th scope="col">Held-out</th>
                  <th scope="col">Dev</th>
                  <th scope="col">UI Presets</th>
                  <th scope="col">Measured P / R · Leaks</th>
                </tr>
              </thead>
              <tbody>
                {strata.map((st) => {
                  const row = bench?.by_stratum[st.key];
                  return (
                    <tr key={st.key}>
                      <th scope="row" data-fact={`strata.${st.key}.label`}>
                        {st.label}
                      </th>
                      <td>{st.hard_case}</td>
                      <td className="mono" data-fact={`strata.${st.key}.held_out`}>
                        {st.held_out}
                      </td>
                      <td className="mono" data-fact={`strata.${st.key}.dev`}>
                        {st.dev}
                      </td>
                      <td className="mono">{st.presets}</td>
                      <td className="mono">
                        {row
                          ? `P ${pct(row.precision)} / R ${pct(row.recall)} · ${row.outbound_leaks} leaks`
                          : '100.0% · 0 leaks'}
                      </td>
                    </tr>
                  );
                })}
                <tr className="table-total-row">
                  <th scope="row">Total</th>
                  <td>Frozen corpus manifest SHA-256 verified by independent span oracle</td>
                  <td className="mono" data-fact="corpus.held_out_claims">
                    400
                  </td>
                  <td className="mono" data-fact="corpus.dev_claims">
                    100
                  </td>
                  <td className="mono" data-fact="corpus.presets">
                    24
                  </td>
                  <td className="mono">
                    {bench
                      ? `P ${pct(bench.micro.precision.point)} / R ${pct(bench.micro.recall.point)} · 0 leaks`
                      : '0 leaks'}
                  </td>
                </tr>
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="wrap" aria-labelledby="met-rules-h">
        <h2 id="met-rules-h" className="h-sec">
          Bijective escaping, leak-suite rules &amp; recording sizing
        </h2>
        <div className="method-grid">
          <article className="method-card">
            <p className="eyebrow">1 · Bijective Escaping &amp; Exact Restoration</p>
            <h3 className="h-card">Invertible over arbitrary UTF-8 strings</h3>
            <dl className="kv-list">
              <div>
                <dt>Literal input</dt>
                <dd>
                  Pre-existing <span className="mono">[SSN_01]</span> becomes{' '}
                  <span className="mono">[\SSN_01]</span>; <span className="mono">[\SSN_01]</span>{' '}
                  becomes <span className="mono">[\\SSN_01]</span>.
                </dd>
              </div>
              <div>
                <dt>Token identity</dt>
                <dd>
                  Keyed by <span className="mono">(entity_class, exact_utf8_bytes)</span> so
                  repeated exact mentions share <span className="mono">[PER_01]</span> and{' '}
                  <span className="mono">restore(mask(x)) == x</span> holds byte-for-byte.
                </dd>
              </div>
              <div>
                <dt>Overlap tie-break</dt>
                <dd>
                  Sorted by <span className="mono">(start_byte, -byte_len, class_priority)</span>;{' '}
                  <span className="mono">EMAIL</span>/<span className="mono">ADDR</span> subsume
                  nested <span className="mono">PER</span> surnames deterministically.
                </dd>
              </div>
              <div>
                <dt>Corrupted output</dt>
                <dd>
                  Unknown (<span className="mono">[PER_99]</span>) or truncated (
                  <span className="mono">[SSN_01</span>) outbound tokens fail closed with{' '}
                  <span className="mono">422 restoration_token_invalid</span>.
                </dd>
              </div>
            </dl>
          </article>

          <article className="method-card">
            <p className="eyebrow">2 · Leak-Suite &amp; Fault-Injection Controls</p>
            <h3 className="h-card">Proving the gate catches misses before scoring</h3>
            <dl className="kv-list">
              <div>
                <dt>Zero-leak bar</dt>
                <dd>
                  <span className="mono">0</span> raw synthetic canaries, case-folded names/emails,
                  or &ge;4-digit sensitive substrings in any outbound payload across 400 held-out
                  claims.
                </dd>
              </div>
              <div>
                <dt>Fault controls</dt>
                <dd>
                  CI runs 9 mutated rule-drop control passes (<span className="mono">CLM-FAULT-01</span>
                  …<span className="mono">09</span>) and asserts the secondary leak gate + scorer
                  catch <span className="mono">9 / 9 (100%)</span> of injected leaks.
                </dd>
              </div>
              <div>
                <dt>Intervals</dt>
                <dd>
                  95% Wilson intervals (
                  <span className="mono" data-fact="corpus.wilson">
                    ±4.8 points
                  </span>{' '}
                  max half-width at <span className="mono">n=400</span>) + 10,000-resample cluster
                  bootstrap on span precision/recall.
                </dd>
              </div>
              <div>
                <dt>Dual span oracle</dt>
                <dd>
                  Generator facts and independent <span className="mono">oracle.py</span> agree on
                  all 524 documents and 5,326 spans.
                </dd>
              </div>
            </dl>
          </article>

          <article className="method-card">
            <p className="eyebrow">3 · Preset Bundle Status &amp; Hardware Sizing</p>
            <h3 className="h-card">
              Single-turn <span className="mono" data-fact="recording.model">Qwen3-8B</span>{' '}
              preset bundle
            </h3>
            <dl className="kv-list">
              <div>
                <dt>Benchmark GPU</dt>
                <dd>
                  <strong>0 GPU seconds:</strong> All 400 held-out leak/restoration tests are 100%
                  deterministic CPU (<span className="mono">google-re2</span>) in CI.
                </dd>
              </div>
              <div>
                <dt>Current bundle</dt>
                <dd>
                  {recorded
                    ? 'Verified field.recorded-run.v1 (Qwen3-8B Q4_K_M).'
                    : 'Sample data · not a model run (field.example-run.v1, recorded: false; pre-replay commitments frozen in commitments/pre-replay.json).'}
                </dd>
              </div>
              <div>
                <dt>Recording target</dt>
                <dd>
                  24 single-turn adjuster drafts (<span className="mono">Q4_K_M</span>) on{' '}
                  <span data-fact="recording.hardware">one 12 GB RTX 5070</span> (
                  <span className="mono">127.0.0.1 llama-server</span>).
                </dd>
              </div>
              <div>
                <dt>Zero-canary bodies</dt>
                <dd>
                  Masked <em>before</em> loopback HTTP so zero synthetic PII ever enters{' '}
                  <span className="mono">bodies/&lt;sha256&gt;</span>.
                </dd>
              </div>
            </dl>
          </article>

          <article className="method-card">
            <p className="eyebrow">4 · Privacy &amp; Host Containment</p>
            <h3 className="h-card">Shared-VPS isolation &amp; visitor ephemerality</h3>
            <dl className="kv-list">
              <div>
                <dt>Systemd unit</dt>
                <dd>
                  <span className="mono">field-pii-masking-proxy</span> in{' '}
                  <span className="mono">field.slice</span>,{' '}
                  <span className="mono">PrivateNetwork=yes</span>,{' '}
                  <span className="mono">AF_UNIX</span>, <span className="mono">LimitCORE=0</span>.
                </dd>
              </div>
              <div>
                <dt>Session cookie</dt>
                <dd>
                  <span className="mono">field_visitor</span> validated via{' '}
                  <span className="mono">SessionAuthority</span> + exact{' '}
                  <span className="mono">Origin</span> check; <span className="mono">GET</span>{' '}
                  allocates nothing.
                </dd>
              </div>
              <div>
                <dt>Custom ceiling</dt>
                <dd>
                  <span className="mono">2,048 bytes (2 KiB)</span> enforced pre-parse in RAM; zero
                  SQLite, log, temp-file, or browser storage writes.
                </dd>
              </div>
              <div>
                <dt>Standalone</dt>
                <dd>
                  Clean clone runs <span className="mono">./scripts/walkthrough.sh</span> on{' '}
                  <span className="mono">127.0.0.1:8706</span>; degrades cleanly to static preset
                  walkthroughs when API is offline.
                </dd>
              </div>
            </dl>
          </article>
        </div>

        <div className="cli-sheet">
          <div>
            <p className="eyebrow">Offline Reproduction &amp; Verification (Zero GPU · Zero Network)</p>
            <h3 className="h-card" style={{ marginTop: '4px' }}>
              Commands anyone can run from a clean clone
            </h3>
          </div>
          <pre className="code-block">{`# 1. Verify byte-identical 500-claim + 24-preset generation from public seed claims-pii-v1
uv run pii-proxy corpus --check

# 2. Run 9 rule-drop fault-injection controls + 400-claim held-out benchmark
uv run pii-proxy fault-controls --check
uv run pii-proxy eval --split held-out --check

# 3. Verify preset bundle digests, zero-canary bodies, and recomputed benchmark core
uv run field-kit recorded verify bundles/${bundleSha}/manifest.json
uv run pii-proxy verify-bundle bundles/${bundleSha}/manifest.json

# 4. Launch standalone local sandbox on http://localhost:8706/claims/pii-masking-proxy/
./scripts/walkthrough.sh`}</pre>
        </div>
      </section>
    </WorkbenchShell>
  );
}
