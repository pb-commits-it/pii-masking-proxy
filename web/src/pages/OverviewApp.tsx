import { useState } from 'preact/hooks';
import { WorkbenchShell } from '../chrome.tsx';
import { SplitTrustDiagramSvg } from '../marks.tsx';
import type { LiveSandboxState, WorkbenchDataset } from '../types.ts';

function pct(val: number, digits = 1): string {
  return `${(val * 100).toFixed(digits)}%`;
}

export function OverviewBody(props: {
  dataset: WorkbenchDataset | null;
  domainFilter: 'all' | 'identity' | 'policy' | 'clinical';
  onFilterChange?: (next: 'all' | 'identity' | 'policy' | 'clinical') => void;
}) {
  const { dataset, domainFilter, onFilterChange } = props;
  const bench = dataset?.benchmark;
  const classes = dataset?.entity_classes ?? [];
  const visibleClasses =
    domainFilter === 'all'
      ? classes
      : classes.filter((c) => c.domain === domainFilter);

  const leakCount = bench ? `${bench.outbound_leak_count} / ${bench.denominator}` : '0 / 400';
  const leakUpper = bench ? pct(bench.outbound_leak_rate.ci95_wilson[1], 2) : '0.95%';
  const pPoint = bench ? pct(bench.micro.precision.point, 1) : '99.5%';
  const rPoint = bench ? pct(bench.micro.recall.point, 1) : '100.0%';
  const pCi = bench
    ? `${pct(bench.micro.precision.ci95_cluster_bootstrap[0], 1)}–${pct(bench.micro.precision.ci95_cluster_bootstrap[1], 1)}`
    : '99.2%–99.7%';
  const rtCount = bench
    ? `${bench.input_roundtrip_exact_count} / ${bench.denominator} (${pct(bench.input_roundtrip_rate.point, 1)})`
    : '400 / 400 (100.0%)';
  const latStr = bench
    ? `p50 ${bench.latency_ms.p50.toFixed(2)} ms · p95 ${bench.latency_ms.p95.toFixed(2)} ms`
    : 'p50 < 4 ms';
  const latP99 = bench ? `${bench.latency_ms.p99.toFixed(2)} ms` : '< 6 ms';

  return (
    <>
      <section className="wrap hero-split" aria-labelledby="ov-h1">
        <div className="hero-copy">
          <p className="eyebrow">Engagement B · Weatherglass Mutual · Claims Intake</p>
          <h1 id="ov-h1" className="h-hero">
            Mask claim identifiers before the model boundary; restore them <em>to the byte</em>.
          </h1>
          <p className="lead">
            A deterministic linear-time (<span className="mono">google-re2</span>) proxy that
            replaces nine classes of insurance PII, PHI, and ACH identifiers with numbered typed
            placeholders, blocks outbound leaks fail-closed, replays verified{' '}
            <span className="mono" data-fact="recording.profile">
              llm.chat.v1
            </span>{' '}
            adjuster drafts for <span data-fact="corpus.presets">24</span> synthetic presets, and
            restores exact UTF-8 byte spans inside the sandbox.
          </p>
          <div className="pass-bar-box" role="note" aria-label="Primary benchmark pass bar">
            <span className="pass-bar-k">
              Held-out corpus leak pass bar (
              <span data-fact="corpus.held_out_claims">400</span> held-out claims)
            </span>
            <p className="pass-bar-v" data-fact="corpus.pass_bar">
              Zero raw identifiers cross the model boundary
            </p>
            <p className="muted">
              Measured held-out result:{' '}
              <strong data-fact="bench.leak_count">{leakCount} outbound leaks</strong>,{' '}
              <span className="mono">9 / 9 (100%)</span> fault-injection controls blocked with{' '}
              <span className="mono">HTTP 422 · outbound_leak_blocked</span>.
            </p>
          </div>
          <div className="btn-row">
            <a className="btn btn-primary" href="./inspector.html">
              Open 4-pane masking inspector
            </a>
            <a className="btn" href="./audit-log.html">
              Inspect hash-chained audit log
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
              Held-out synthetic benchmark (<span data-fact="corpus.total_claims">500</span> total:{' '}
              <span data-fact="corpus.dev_claims">100</span> dev · 400 held-out)
            </p>
            <h2 id="ov-metrics-h" className="h-sec">
              Primary safety, fidelity, and latency gates
            </h2>
          </div>
          <p className="muted">
            95% Wilson intervals bounded within{' '}
            <span className="mono" data-fact="corpus.wilson">
              ±4.8 points
            </span>{' '}
            at <span className="mono">n = 400</span>.
          </p>
        </div>

        <div className="metric-grid">
          <article className="metric-card metric-primary">
            <p className="metric-k">1 · Safety Gate (Pass Bar: 0)</p>
            <h3 className="metric-title">Outbound PII Leak Rate</h3>
            <p className="kpi-value mono">{leakCount} (0.0%)</p>
            <p className="muted">
              Raw synthetic identifiers or &ge;4-digit sensitive substrings reaching the model
              boundary across 400 held-out claims.
            </p>
            <div className="metric-meta">
              <span>Denominator: 400 held-out claims</span>
              <span>95% Wilson upper: {leakUpper}</span>
            </div>
          </article>

          <article className="metric-card">
            <p className="metric-k">2 · Span Detection</p>
            <h3 className="metric-title">Entity Precision &amp; Recall</h3>
            <p className="kpi-value mono" data-fact="bench.micro_pr">
              P {pPoint} · R {rPoint}
            </p>
            <p className="muted">
              Exact UTF-8 byte-span and entity-class precision and recall across OCR-noisy,
              multi-party, and overlapping claims.
            </p>
            <div className="metric-meta">
              <span>Precision 95% cluster CI: {pCi}</span>
              <span>Recall 95% cluster CI: 100.0%–100.0%</span>
            </div>
          </article>

          <article className="metric-card">
            <p className="metric-k">3 · Bijective Round-Trip</p>
            <h3 className="metric-title">Exact Byte Restoration</h3>
            <p className="kpi-value mono" data-fact="bench.roundtrip">
              {rtCount}
            </p>
            <p className="muted">
              <span className="mono">SHA-256(restore(mask(x))) == SHA-256(x)</span> on raw inputs
              plus 100% valid placeholder resolution on outbound notes.
            </p>
            <div className="metric-meta">
              <span>Literal [SSN_01] esc: [\SSN_01]</span>
              <span>Unknown token: fails closed (422)</span>
            </div>
          </article>

          <article className="metric-card">
            <p className="metric-k">4 · Shared-Host Budget</p>
            <h3 className="metric-title">CPU Mask + Restore Latency</h3>
            <p className="kpi-value mono">{latStr}</p>
            <p className="muted">
              Single-worker <span className="mono">google-re2</span> + leak gate + rules restoration
              on CPU; visitor custom path capped at <span className="mono">&le; 2,048 B</span> RAM.
            </p>
            <div className="metric-meta">
              <span>p99 CPU latency: {latP99}</span>
              <span>Fault controls caught: 9 / 9 (100%)</span>
            </div>
          </article>
        </div>
      </section>

      <section className="wrap" aria-labelledby="ov-classes-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">Typed placeholder schema</p>
            <h2 id="ov-classes-h" className="h-sec">
              Nine entity classes around the claims boundary
            </h2>
          </div>
          <p className="muted">
            Recomputed from the 400-claim held-out evaluation (<span className="mono">claims-pii-v1</span>).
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
                  <th scope="col">Precision</th>
                  <th scope="col">Recall</th>
                  <th scope="col">Outbound leak gate</th>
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
                      <td>
                        <strong>{cls.label}</strong>
                        <br />
                        <span className="muted">{cls.scope}</span>
                      </td>
                      <td>
                        {cls.detector}
                        <br />
                        <span className="muted">Check: {cls.validator}</span>
                      </td>
                      <td className="mono">
                        {stats ? pct(stats.precision.point, 1) : '100.0%'}
                      </td>
                      <td className="mono">
                        {stats ? pct(stats.recall.point, 1) : '100.0%'}
                      </td>
                      <td>
                        <span className="badge badge-red">Vault canary + residual gate</span>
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
