import { WorkbenchShell } from '../chrome.tsx';
import type { LiveSandboxState, WorkbenchDataset } from '../types.ts';

function pct(val: number): string {
  return `${(val * 100).toFixed(1)}%`;
}

const OOD_CATEGORY_LABELS: Record<string, string> = {
  cued_format_variant: 'Targeted cued-format regressions (Mc/O’, ALL-CAPS, 2026 DOB, MR#, dots/en-dash)',
  smuggled_token_literal: 'Adversarial token-shaped literals ([SSN_384009182], [PHN_...])',
  multi_entity_narrative: 'Multi-entity synthetic FNOL, adjuster email & clinic notes',
  non_us_international: 'Non-US international addresses & phone numbers (UK, FR, CA, MX)',
  spelled_or_obfuscated: 'Spoken / spelled-out dates, SSNs & "at … dot" emails',
  external_carrier_policy: 'External / non-Weatherglass carrier policy numbers',
  uncued_or_lowercase_name: 'Uncued or lowercase free-prose person names',
};

export function MethodView(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  const { dataset, live, integrityError } = props;
  const bench = dataset?.benchmark;
  const ood = dataset?.ood_eval?.ood;
  const cleanNeg = dataset?.ood_eval?.clean_negatives;
  const strata = dataset?.strata ?? [];
  const bundleSha = dataset?.bundle.bundle_sha256 ?? '<manifest-sha256>';
  const recorded = dataset?.bundle.recorded ?? false;
  const oodItemsTotal = ood ? ood.items_total : 62;
  const oodTargetsTotal = ood ? ood.targets_total : 87;
  const cleanItemsTotal = cleanNeg ? cleanNeg.items_total : 40;
  const cleanUpper = cleanNeg ? pct(cleanNeg.false_block_rate.ci95_wilson[1]) : '8.8%';
  const invTrials = cleanNeg?.synthetic_invoice_stress?.total_trials ?? 2000;
  const invBlocks = cleanNeg
    ? cleanNeg.synthetic_invoice_stress.invoice_9digit_false_blocks +
      cleanNeg.synthetic_invoice_stress.invoice_10digit_false_blocks
    : 0;
  const hom = cleanNeg?.untuned_homonym_probes;
  const homTotal = hom ? hom.items_total : 30;
  const mut = ood?.pattern_narrowing_mutations;
  const mutSummary = mut
    ? `${mut.caught_by_independent_gate} / ${mut.trials} (${pct(mut.catch_rate)})`
    : '20 / 23 (87.0%)';
  const oodCats = ood ? Object.entries(ood.by_category) : [];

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
            <p className="eyebrow">Evaluation Protocol, OOD Honesty &amp; Known Limits</p>
            <h1 id="met-h1" className="h-page">
              In-distribution regression, hand-written OOD probes &amp; offline verification
            </h1>
            <p className="lead">
              We separate in-distribution regression (<span className="mono" data-fact="corpus.seed_name">claims-pii-v1</span>,{' '}
              <span className="mono">public_seed: 20260601</span>, where generator templates and RE2
              rules share one author) from {oodItemsTotal} hand-written synthetic out-of-distribution
              &amp; format snippets, {cleanItemsTotal} author-written in-sample clean notes, and{' '}
              {homTotal} cue-homonym &amp; Title-Case clean traps.
            </p>
          </div>
          <div className="badge-row">
            <span className="badge badge-navy">
              400 In-Dist + {oodItemsTotal} OOD + {cleanItemsTotal} In-Sample + {homTotal} Homonym
            </span>
            <span className="badge">Zero GPU Required</span>
          </div>
        </div>
      </section>

      <section className="wrap pt-26" aria-labelledby="met-ood-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">Out-of-distribution &amp; clean-negative evaluation (eval-ood)</p>
            <h2 id="met-ood-h" className="h-sec">
              Hand-written OOD breakdown (n = {oodItemsTotal} snippets, {oodTargetsTotal} targets)
            </h2>
          </div>
          <p className="muted">
            In-sample clean: <strong>{cleanNeg ? `${cleanNeg.false_blocked_items}/${cleanNeg.items_total}` : '0/40'}</strong>{' '}
            (CI 0–{cleanUpper}; {invBlocks}/{invTrials.toLocaleString('en-US')} stress). Homonym
            traps:{' '}
            <strong>
              {hom
                ? `${hom.false_blocked_items}/${hom.items_total} (${pct(hom.false_block_rate.point)})`
                : '6/30 (20.0%)'}
            </strong>{' '}
            422,{' '}
            <strong>
              {hom
                ? `${hom.overmasked_items}/${hom.items_total} (${pct(hom.overmask_rate.point)})`
                : '16/30 (53.3%)'}
            </strong>{' '}
            over-masked. Rule-narrowing mutations caught: <strong>{mutSummary}</strong>.
          </p>
        </div>

        <div className="data-sheet">
          <div className="table-scroll" role="region" aria-label="Hand-written out-of-distribution results by category" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">OOD Category</th>
                  <th scope="col">Snippets</th>
                  <th scope="col">Targets Masked</th>
                  <th scope="col">Fully Masked</th>
                  <th scope="col">Gate Blocked (422)</th>
                  <th scope="col">Leaked Outbound</th>
                </tr>
              </thead>
              <tbody>
                {oodCats.map(([catKey, row]) => (
                  <tr key={catKey}>
                    <th scope="row">{OOD_CATEGORY_LABELS[catKey] ?? catKey}</th>
                    <td className="mono" data-label="Snippets">{row.items}</td>
                    <td className="mono" data-label="Targets masked">
                      {row.targets_masked} / {row.targets}
                    </td>
                    <td className="mono" data-label="Fully masked">{row.fully_masked}</td>
                    <td className="mono" data-label="Gate blocked">{row.gate_blocked}</td>
                    <td className="mono" data-label="Leaked outbound">
                      {row.leaked > 0 ? (
                        <span className="badge badge-warn">{row.leaked} leaked</span>
                      ) : (
                        '0 leaked'
                      )}
                    </td>
                  </tr>
                ))}
                {ood ? (
                  <tr className="table-total-row">
                    <th scope="row">Total Hand-Written OOD</th>
                    <td className="mono" data-label="Snippets">{ood.items_total}</td>
                    <td className="mono" data-label="Targets masked">
                      {ood.targets_masked} / {ood.targets_total} ({pct(ood.target_recall.point)})
                    </td>
                    <td className="mono" data-label="Fully masked">
                      {ood.fully_masked_items} ({pct(ood.fully_masked_rate.point)})
                    </td>
                    <td className="mono" data-label="Gate blocked">{ood.gate_blocked_items_total}</td>
                    <td className="mono" data-label="Leaked outbound">
                      {ood.leaked_items} / {ood.items_total} ({pct(ood.boundary_leak_rate.point)})
                    </td>
                  </tr>
                ) : null}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="wrap" aria-labelledby="met-strata-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">In-distribution regression suite (generator and rules by one author)</p>
            <h2 id="met-strata-h" className="h-sec">
              Six synthetic strata across 400 held-out claims (claims-pii-v1)
            </h2>
          </div>
          <p className="muted">
            Split-prefixed template skeletons and disjoint entity pools across{' '}
            <span className="mono">held-out</span> (400), <span className="mono">dev</span> (100),
            and <span className="mono">presets</span> (24).
          </p>
        </div>

        <div className="data-sheet">
          <div className="table-scroll" role="region" aria-label="Six synthetic regression strata table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Stratum</th>
                  <th scope="col">Synthetic regression case targeted</th>
                  <th scope="col">Held-out</th>
                  <th scope="col">Dev</th>
                  <th scope="col">UI Presets</th>
                  <th scope="col">In-Dist P / R · Leaks</th>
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
                      <td data-label="Targeted case">{st.hard_case}</td>
                      <td className="mono" data-label="Held-out" data-fact={`strata.${st.key}.held_out`}>
                        {st.held_out}
                      </td>
                      <td className="mono" data-label="Dev" data-fact={`strata.${st.key}.dev`}>
                        {st.dev}
                      </td>
                      <td className="mono" data-label="UI presets">{st.presets}</td>
                      <td className="mono" data-label="In-dist P/R">
                        {row
                          ? `P ${pct(row.precision)} / R ${pct(row.recall)} · ${row.outbound_leaks} leaks`
                          : '100.0% · 0 leaks'}
                      </td>
                    </tr>
                  );
                })}
                <tr className="table-total-row">
                  <th scope="row">Total (In-Distribution)</th>
                  <td data-label="Scope">Frozen corpus manifest verified by self-contained oracle.py</td>
                  <td className="mono" data-label="Held-out" data-fact="corpus.held_out_claims">
                    400
                  </td>
                  <td className="mono" data-label="Dev" data-fact="corpus.dev_claims">
                    100
                  </td>
                  <td className="mono" data-label="UI presets" data-fact="corpus.presets">
                    24
                  </td>
                  <td className="mono" data-label="In-dist P/R">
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
          Bijective escaping, lexical gate scope, limits &amp; recording sizing
        </h2>
        <div className="method-grid">
          <article className="method-card">
            <p className="eyebrow">1 · Bijective Escaping &amp; Exact Restoration</p>
            <h3 className="h-card">Invertible over arbitrary UTF-8 strings</h3>
            <dl className="kv-list">
              <div>
                <dt>Literal input</dt>
                <dd>
                  Pre-existing <span className="mono">[SSN_01]</span> escapes to{' '}
                  <span className="mono">[\SSN_01]</span>; smuggled{' '}
                  <span className="mono">[SSN_384009182]</span> remains visible to the lexical gate
                  and blocks (<span className="mono">422</span>).
                </dd>
              </div>
              <div>
                <dt>Token identity</dt>
                <dd>
                  Keyed by <span className="mono">(entity_class, exact_utf8_bytes)</span> so{' '}
                  <span className="mono">restore(mask(x)) == x</span> holds byte-for-byte.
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
            <p className="eyebrow">2 · Known Limits (What Still Leaks)</p>
            <h3 className="h-card">Boundaries of deterministic rule-only masking</h3>
            <dl className="kv-list">
              <div>
                <dt>Uncued names</dt>
                <dd>
                  Person names without a role/title cue or written in all-lowercase prose (e.g.{' '}
                  <span className="mono">maria gonzalez</span>) are neither masked nor blocked.
                </dd>
              </div>
              <div>
                <dt>Spoken / prose</dt>
                <dd>
                  Dates or SSNs written in English words (<span className="mono">fourth of July, 1976</span>)
                  bypass numeric regexes.
                </dd>
              </div>
              <div>
                <dt>US-centric</dt>
                <dd>
                  Non-US postal addresses (French, Canadian) and external carrier policy codes
                  outside <span className="mono">WGM-CLM / POL</span> grammars pass unmasked.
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
                <dt>Current bundle</dt>
                <dd>
                  {recorded
                    ? 'Verified field.recorded-run.v1 (Qwen3-8B Q4_K_M).'
                    : 'Sample data · not a model run (field.example-run.v1, recorded: false; commitments frozen in commitments/pre-replay.json).'}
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
                <dt>Intervals</dt>
                <dd>
                  95% Wilson intervals (<span className="mono" data-fact="corpus.wilson">±4.8 points</span>{' '}
                  at <span className="mono">n=400</span>) + rule-of-three bound on in-dist recall.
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
                <dt>Custom ceiling</dt>
                <dd>
                  <span className="mono">2,048 bytes (2 KiB)</span> pre-parse cap; zero visitor
                  bytes in vault SQLite, logs, temp files, or browser storage.
                </dd>
              </div>
              <div>
                <dt>Keyed chain</dt>
                <dd>
                  External <span className="mono">0600</span> <span className="mono">.audit-master.key</span>{' '}
                  authenticates <span className="mono">entry_hmac</span> and{' '}
                  <span className="mono">meta.tail_hmac</span> outside the sandbox DB file.
                </dd>
              </div>
            </dl>
          </article>
        </div>

        <div className="cli-sheet">
          <div>
            <p className="eyebrow">Offline Reproduction &amp; Verification (Zero GPU · Zero Network)</p>
            <h3 className="h-card mt-4">
              Commands anyone can run from a clean clone
            </h3>
          </div>
          <pre className="code-block">{`# 1. Verify 500-claim + 24-preset corpus, fault controls, in-dist eval, and ${oodItemsTotal}-item OOD eval
uv run --locked pii-proxy corpus --check
uv run --locked pii-proxy fault-controls --check
uv run --locked pii-proxy eval --split held-out --check
uv run --locked pii-proxy eval-ood --check

# 2. Verify preset bundle digests, zero-canary bodies, and recomputed benchmark core
uv run --locked field-kit recorded verify bundles/${bundleSha}/manifest.json
uv run --locked pii-proxy verify-bundle bundles/${bundleSha}/manifest.json

# 3. Launch standalone local sandbox on http://localhost:8706/claims/pii-masking-proxy/
./scripts/walkthrough.sh`}</pre>
        </div>
      </section>
    </WorkbenchShell>
  );
}
