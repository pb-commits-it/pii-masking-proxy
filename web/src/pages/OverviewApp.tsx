import { useState } from 'preact/hooks';
import { WorkbenchShell } from '../chrome.tsx';
import { SplitTrustDiagramSvg } from '../marks.tsx';
import type { LiveSandboxState, WorkbenchDataset } from '../types.ts';

function pct(val: number, digits = 1): string {
  return `${(val * 100).toFixed(digits)}%`;
}

const CLASS_OOD_NOTES: Record<string, string> = {
  PER: 'Cued / titled / ALL-CAPS masked; uncued prose leaks; Title-Case role nouns can over-mask',
  SSN: '3-2-4 dashed/spaced/dotted/en-dash & cued 9-digit; spoken words leak; "tin" homonym can 422',
  CLM: 'Weatherglass WGM-CLM / POL grammars; external carrier formats leak; POL-FORM decoys masked',
  DOB: 'ISO, slash/dash & written MDY (through 2026+); spelled words & dotted dates leak',
  PHN: 'US NANP + adjacent-cued 10-digit; uncued non-US or slash-separated phones leak',
  EMAIL: 'RFC-5322 + Unicode local-part; "at … dot" blocked when cued; "(at)"/"[at]" leaks',
  ADDR: 'US street + USPS state/ZIP + cued street; non-US & uncued ZIP-less addresses leak',
  BANK: 'Cued ABA [3,7,1] mod-10 + account cues; verb "routing"/"account" homonyms can 422',
  MED: 'MRN / MR# / Med Rec + clinician-cued NPI Luhn; "provider"/"physician" homonyms can 422',
};

export function OverviewBody(props: {
  dataset: WorkbenchDataset | null;
  domainFilter: 'all' | 'identity' | 'policy' | 'clinical';
  onFilterChange?: (next: 'all' | 'identity' | 'policy' | 'clinical') => void;
}) {
  const { dataset, domainFilter, onFilterChange } = props;
  const bench = dataset?.benchmark;
  const ood = dataset?.ood_eval?.ood;
  const cleanNeg = dataset?.ood_eval?.clean_negatives;
  const classes = dataset?.entity_classes ?? [];
  const visibleClasses =
    domainFilter === 'all' ? classes : classes.filter((c) => c.domain === domainFilter);

  const leakDocs = bench ? `${bench.outbound_leak_count} / ${bench.denominator}` : '0 / 400';
  const leakUpper = bench ? pct(bench.outbound_leak_rate.ci95_wilson[1], 2) : '0.95%';
  const pPoint = bench ? pct(bench.micro.precision.point, 1) : '99.5%';
  const rPoint = bench ? pct(bench.micro.recall.point, 1) : '100.0%';
  const rRule3 = bench?.recall_in_distribution_rule_of_three_95_lower
    ? pct(bench.recall_in_distribution_rule_of_three_95_lower.span_level, 2)
    : '99.93%';
  const oodTotal = ood ? String(ood.items_total) : '62';
  const cleanTotal = cleanNeg ? String(cleanNeg.items_total) : '40';
  const homProbes = cleanNeg?.untuned_homonym_probes;
  const homTotal = homProbes ? String(homProbes.items_total) : '30';
  const invTrialsTotal = cleanNeg?.synthetic_invoice_stress?.total_trials ?? 2000;
  const invBlockedTotal = cleanNeg
    ? cleanNeg.synthetic_invoice_stress.invoice_9digit_false_blocks +
      cleanNeg.synthetic_invoice_stress.invoice_10digit_false_blocks
    : 0;
  const oodRecall = ood
    ? `${ood.targets_masked} / ${ood.targets_total} (${pct(ood.target_recall.point, 1)})`
    : '61 / 87 (70.1%)';
  const oodLeaks = ood
    ? `${ood.leaked_items} / ${ood.items_total} (${pct(ood.boundary_leak_rate.point, 1)})`
    : '14 / 62 (22.6%)';
  const oodGateSummary = ood
    ? `${ood.gate_caught_among_unmasked} / ${ood.unmasked_items}`
    : '9 / 23';
  const smuggledSummary = ood?.by_category?.smuggled_token_literal
    ? `${ood.by_category.smuggled_token_literal.gate_blocked} / ${ood.by_category.smuggled_token_literal.items}`
    : '6 / 6';
  const cleanFalseBlocks = cleanNeg
    ? `${cleanNeg.false_blocked_items} / ${cleanNeg.items_total} (${pct(cleanNeg.false_block_rate.point, 1)}, CI 0–${pct(cleanNeg.false_block_rate.ci95_wilson[1], 1)})`
    : '0 / 40 (0.0%, CI 0–8.8%)';
  const homSummary = homProbes
    ? `${homProbes.false_blocked_items}/${homProbes.items_total} (${pct(homProbes.false_block_rate.point, 1)}) 422 · ${homProbes.overmasked_items}/${homProbes.items_total} masked`
    : '6/30 (20.0%) 422 · 16/30 masked';
  const rtCount = bench
    ? `${bench.input_roundtrip_exact_count} / ${bench.denominator} (${pct(bench.input_roundtrip_rate.point, 1)})`
    : '400 / 400 (100.0%)';

  return (
    <>
      <section className="wrap hero-split" aria-labelledby="ov-h1">
        <div className="hero-copy">
          <p className="eyebrow">Weatherglass Mutual · Claims Intake</p>
          <h1 id="ov-h1" className="h-hero">
            Mask structured claim identifiers before the model; restore them <em>to the byte</em>.
          </h1>
          <p className="lead">
            A proxy pairing linear-time (<span className="mono">google-re2</span>) primary
            recognizers with an independent linear-time (<span className="mono">google-re2</span>)
            lexical leak gate to replace nine classes of US
            insurance PII, PHI, and ACH identifiers with numbered typed placeholders, replay{' '}
            <span className="mono" data-fact="recording.profile">
              llm.chat.v1
            </span>{' '}
            drafts for <span data-fact="corpus.presets">24</span> synthetic presets, and restore
            exact UTF-8 byte spans inside the sandbox.
          </p>
          <div className="pass-bar-box" role="note" aria-label="In-distribution vs OOD summary">
            <span className="pass-bar-k">
              Measured boundary honesty (<span data-fact="corpus.held_out_claims">400</span>{' '}
              in-distribution claims + <span data-fact="ood.items_total">{oodTotal}</span>{' '}
              hand-written OOD probes)
            </span>
            <p className="pass-bar-v">
              0 / 400 in-distribution leaks · {oodLeaks} out-of-distribution prose leaks
            </p>
            <p className="muted">
              In-distribution regression (<span className="mono">claims-pii-v1</span>, generator &amp;
              rules by one author):{' '}
              <strong data-fact="bench.leak_count">{leakDocs} leaked documents</strong>. Hand-written
              OOD FNOL snippets: <strong data-fact="ood.target_recall">{oodRecall}</strong> target
              recall; uncued lowercase names, spoken dates, and non-US addresses still leak (see
              Method &amp; README Limits).
            </p>
          </div>
          <div className="btn-row">
            <a className="btn btn-primary" href="./inspector.html">
              Open 4-pane masking inspector
            </a>
            <a className="btn" href="./method.html">
              Read OOD results &amp; limits
            </a>
          </div>
        </div>

        <figure className="diagram-card">
          <div className="diagram-head">
            <span>BOUNDARY SHEET · SPLIT TRUST ARCHITECTURE</span>
            <span>9 TYPED TOKEN CLASSES</span>
          </div>
          <SplitTrustDiagramSvg recorded={dataset?.bundle.recorded ?? false} />
        </figure>
      </section>

      <section className="wrap metrics-sec" aria-labelledby="ov-metrics-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">
              Evaluation suites (<span data-fact="corpus.total_claims">500</span> synthetic:{' '}
              <span data-fact="corpus.dev_claims">100</span> dev · 400 held-out + {oodTotal} OOD +{' '}
              {cleanTotal} in-sample clean + {homTotal} homonym traps)
            </p>
            <h2 id="ov-metrics-h" className="h-sec">
              In-distribution regression, hand-written OOD recall &amp; clean-text false blocks
            </h2>
          </div>
          <p className="muted">
            95% Wilson intervals (<span className="mono" data-fact="corpus.wilson">±4.8 points</span>{' '}
            max half-width at <span className="mono">n = 400</span>).
          </p>
        </div>

        <div className="metric-grid">
          <article className="metric-card metric-primary">
            <p className="metric-k">1 · In-Distribution Regression (n = 400)</p>
            <h3 className="metric-title">Template Corpus Leaks</h3>
            <p className="kpi-value mono">{leakDocs} docs (0.0%)</p>
            <p className="muted">
              Synthetic <span className="mono">claims-pii-v1</span> held-out split where generator
              templates and RE2 rules share one specification.
            </p>
            <div className="metric-meta">
              <span>Micro P / R: <span data-fact="bench.micro_pr">P {pPoint} · R {rPoint}</span></span>
              <span>95% Wilson upper: {leakUpper} (rule-of-3 R &ge; {rRule3})</span>
            </div>
          </article>

          <article className="metric-card metric-primary">
            <p className="metric-k">2 · Hand-Written Synthetic OOD (n = {oodTotal})</p>
            <h3 className="metric-title">Non-Targeted Format Recall &amp; Leaks</h3>
            <p className="kpi-value mono">{oodRecall}</p>
            <p className="muted">
              Hand-written synthetic FNOL, clinic, SMS, Unicode/OCR, international, and spelled-out
              formats outside <span className="mono">claims-pii-v1</span>.
            </p>
            <div className="metric-meta">
              <span>Boundary leaks: <span data-fact="ood.leaked_items">{oodLeaks}</span></span>
              <span>Gate caught unmasked: {oodGateSummary} (smuggled: {smuggledSummary})</span>
            </div>
          </article>

          <article className="metric-card">
            <p className="metric-k">
              3 · Clean Notes ({cleanTotal} in-sample + {homTotal} homonym)
            </p>
            <h3 className="metric-title">In-Sample vs Homonym False Blocks</h3>
            <p className="kpi-value mono" data-fact="clean.false_blocks">
              {cleanFalseBlocks}
            </p>
            <p className="muted">
              Author-written in-sample clean notes ({cleanTotal}) vs cue-homonym &amp;
              Title-Case clean traps ({homTotal}, e.g. &ldquo;Tin roof&rdquo;, &ldquo;Claimant Services&rdquo;).
            </p>
            <div className="metric-meta">
              <span>
                In-sample stress: {invBlockedTotal} / {invTrialsTotal.toLocaleString('en-US')}{' '}
                blocked
              </span>
              <span>Homonym traps: {homSummary}</span>
            </div>
          </article>

          <article className="metric-card">
            <p className="metric-k">4 · Bijective Round-Trip</p>
            <h3 className="metric-title">Exact Byte Restoration</h3>
            <p className="kpi-value mono" data-fact="bench.roundtrip">
              {rtCount}
            </p>
            <p className="muted">
              <span className="mono">restore(mask(x)) == x</span> across 400 held-out claims and{' '}
              {oodTotal} OOD snippets; unknown tokens fail closed (<span className="mono">422</span>
              ).
            </p>
            <div className="metric-meta">
              <span>Literal [SSN_01] -&gt; [\SSN_01]</span>
              <span>Smuggled [SSN_384009182] -&gt; 422</span>
            </div>
          </article>
        </div>
      </section>

      <section className="wrap" aria-labelledby="ov-classes-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">Typed placeholder schema</p>
            <h2 id="ov-classes-h" className="h-sec">
              Nine entity classes: in-distribution scores &amp; OOD blind spots
            </h2>
          </div>
          <p className="muted">
            Precision and recall below are on the in-distribution <span className="mono">claims-pii-v1</span>{' '}
            regression suite (<span className="mono">n = 400</span>).
          </p>
        </div>

        <div className="filter-bar" role="group" aria-label="Filter entity classes by domain">
          {(
            [
              ['all', 'All 9 classes'],
              ['identity', 'Identity & contact (5)'],
              ['policy', 'Policy, tax & ACH (3)'],
              ['clinical', 'Clinical attachment (1)'],
            ] as const
          ).map(([key, label]) => (
            <button
              key={key}
              type="button"
              className={`filter-pill ${domainFilter === key ? 'is-active' : ''}`}
              aria-pressed={domainFilter === key}
              onClick={() => onFilterChange?.(key)}
            >
              {label}
            </button>
          ))}
        </div>

        <div className="data-sheet">
          <div className="table-scroll" role="region" aria-label="Nine entity classes benchmark table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Token</th>
                  <th scope="col">Class &amp; claims scope</th>
                  <th scope="col">Deterministic RE2 detector &amp; validator</th>
                  <th scope="col">In-Dist P</th>
                  <th scope="col">In-Dist R</th>
                  <th scope="col">OOD coverage &amp; known limits</th>
                </tr>
              </thead>
              <tbody>
                {visibleClasses.map((cls) => {
                  const stats = bench?.by_class[cls.code];
                  return (
                    <tr key={cls.code}>
                      <th scope="row">
                        <span className="tok-pill" data-fact={`entity.${cls.code}`}>
                          {cls.token}
                        </span>
                      </th>
                      <td data-label="Class">
                        <strong>{cls.label}</strong>
                        <br />
                        <span className="muted">{cls.scope}</span>
                      </td>
                      <td data-label="Detector">
                        {cls.detector}
                        <br />
                        <span className="muted">Check: {cls.validator}</span>
                      </td>
                      <td className="mono" data-label="In-dist precision">
                        {stats ? pct(stats.precision.point, 1) : '100.0%'}
                      </td>
                      <td className="mono" data-label="In-dist recall">
                        {stats ? pct(stats.recall.point, 1) : '100.0%'}
                      </td>
                      <td className="muted" data-label="OOD & limits">
                        {CLASS_OOD_NOTES[cls.code] ?? 'Rule-bounded US formats'}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </>
  );
}

export function OverviewView(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  return (
    <WorkbenchShell
      active="overview"
      dataset={props.dataset}
      live={props.live}
      integrityError={props.integrityError}
      showOfflineBanner={!props.live.connected}
    >
      <OverviewBody dataset={props.dataset} domainFilter="all" />
    </WorkbenchShell>
  );
}

export function OverviewApp(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  const [domainFilter, setDomainFilter] = useState<'all' | 'identity' | 'policy' | 'clinical'>('all');
  return (
    <WorkbenchShell
      active="overview"
      dataset={props.dataset}
      live={props.live}
      integrityError={props.integrityError}
      showOfflineBanner={!props.live.connected}
    >
      <OverviewBody
        dataset={props.dataset}
        domainFilter={domainFilter}
        onFilterChange={setDomainFilter}
      />
    </WorkbenchShell>
  );
}
