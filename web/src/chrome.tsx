import type { ComponentChildren } from 'preact';
import { FieldLogoSvg, WeatherglassMarkSvg } from './marks.tsx';
import { syncThemeChoice, type ThemeChoice } from './theme.ts';
import type { LiveSandboxState, ScreenKey, WorkbenchDataset } from './types.ts';

const TABS: ReadonlyArray<{ key: ScreenKey; label: string; href: string }> = [
  { key: 'overview', label: 'Overview', href: './overview.html' },
  { key: 'inspector', label: 'Inspector', href: './inspector.html' },
  { key: 'audit-log', label: 'Audit Log', href: './audit-log.html' },
  { key: 'method', label: 'Method', href: './method.html' },
];

function handleCycleTheme() {
  if (typeof document === 'undefined') return;
  const cur = (document.documentElement.dataset.theme as ThemeChoice | undefined) ?? 'system';
  const next: ThemeChoice =
    cur === 'system' ? 'dark' : cur === 'dark' ? 'light' : 'system';
  syncThemeChoice(next, true);
}

export function WorkbenchShell(props: {
  active: ScreenKey;
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
  showOfflineBanner?: boolean;
  children: ComponentChildren;
}) {
  const { active, dataset, live, integrityError, showOfflineBanner, children } = props;
  const recorded = dataset?.bundle.recorded ?? false;
  const bundleLabel = dataset?.bundle.label ?? 'Sample data · not a model run';
  const bundleSchema = dataset?.bundle.schema ?? 'field.example-run.v1';
  const statusText = live.connected
    ? `Live sandbox · gen #${live.generation}`
    : 'Static walkthrough';
  const offlineBannerText = recorded
    ? 'Live sandbox unavailable · browsing recorded preset walkthroughs'
    : 'Live sandbox unavailable · browsing sample preset walkthroughs';

  const themeSuffix = '';

  return (
    <>
      <a className="skip-link" href="#main">
        Skip to content
      </a>

      <header className="fk-hub-bar on-dark">
        <a
          className="fk-hub-home"
          href={`./overview.html${themeSuffix}`}
          aria-label="field: PII masking proxy overview"
        >
          <FieldLogoSvg size="sm" />
        </a>
        <p className="fk-hub-crumbs">
          <span>Field deployment portfolio</span>
          <span className="fk-hub-crumbs-sep" aria-hidden="true" />
          <span data-fact="client.name">Weatherglass Mutual</span>
          <span className="fk-hub-crumbs-sep" aria-hidden="true" />
          <span data-fact="project.title">PII masking proxy</span>
        </p>
        <p className="fk-plate plate" role="note">
          Demo · fictional client
          <span className="fk-plate-extra"> · Synthetic data</span>
        </p>
      </header>

      <nav className="wg-bar on-dark" aria-label="Weatherglass Mutual workspace">
        <a className="wg-brand" href={`./overview.html${themeSuffix}`}>
          <WeatherglassMarkSvg size={34} />
          <span className="wg-brand-meta">
            <span className="wg-brand-name">Weatherglass Mutual</span>
            <span className="wg-brand-sub">Claims Intake · Boundary Proxy</span>
          </span>
        </a>
        <div className="wg-nav">
          {TABS.map((tab) => (
            <a
              key={tab.key}
              className="wg-tab"
              href={`${tab.href}${themeSuffix}`}
              aria-current={tab.key === active ? 'page' : undefined}
            >
              {tab.label}
            </a>
          ))}
        </div>
        <div className="wg-bar-right">
          <div className="wg-status" role="status">
            <span
              className={`wg-status-dot ${live.connected ? 'wg-dot-live' : ''}`}
              aria-hidden="true"
            />
            <span>{statusText}</span>
          </div>
          <button
            type="button"
            id="btn-theme-toggle"
            className="theme-toggle"
            onClick={handleCycleTheme}
            aria-label="Color theme: system. Activate to switch theme."
          >
            Theme: system
          </button>
        </div>
      </nav>

      <main id="main">
        <div className="review-strip prov-strip">
          <div className="wrap review-strip-in">
            <p>
              <strong>{bundleLabel}:</strong>{' '}
              {recorded
                ? '24 synthetic presets backed by verified Qwen3-8B llm.chat.v1 recordings.'
                : `24 preset adjuster drafts use deterministic sample bundle (${bundleSchema}) until the planned Qwen3-8B recording pass runs.`}
            </p>
            <div className="badge-row">
              <span className="badge badge-navy">Synthetic data</span>
              <span className="badge" data-fact="project.route">
                /claims/pii-masking-proxy/
              </span>
              <span className="badge" data-fact="corpus.seed_name">
                Seed: claims-pii-v1
              </span>
            </div>
          </div>
        </div>

        {integrityError ? (
          <div className="wrap pt-16">
            <div className="tamper-alert" role="alert">
              BUNDLE INTEGRITY VERIFICATION FAILED: {integrityError}
            </div>
          </div>
        ) : null}

        {showOfflineBanner && !live.probing ? (
          <div className="wrap pt-16">
            <div className="degraded-banner is-visible" id="offline-fallback-banner" role="status">
              <strong>{offlineBannerText}:</strong> Live API socket is offline; all 24 verified
              preset 4-pane traces, sample SHA-256 hash-chain receipts, and benchmark metrics
              remain interactive over static verified JSON while live mutations fail closed.
            </div>
          </div>
        ) : null}

        {children}
      </main>

      <footer className="hub-foot on-dark">
        <div className="wrap hub-foot-in">
          <div className="hub-foot-mark">
            <FieldLogoSvg size="md" />
            <p className="hub-foot-line">
              Field deployment portfolio · Weatherglass Mutual (claims intake).
            </p>
          </div>
          <div className="hub-foot-fine">
            <p className="fk-plate plate" role="note">
              Demo · fictional client
            </p>
            <p>
              Weatherglass Mutual is a fictional regional mutual insurer created for this
              engineering portfolio. Every claim, person, SSN, policy ID, medical record, and
              routing number in preset examples is synthetic.
            </p>
          </div>
          <nav className="hub-foot-nav" aria-label="Screen navigation">
            <a href={`./overview.html${themeSuffix}`}>1 · Overview &amp; benchmark</a>
            <a href={`./inspector.html${themeSuffix}`}>2 · Live masking inspector</a>
            <a href={`./audit-log.html${themeSuffix}`}>3 · Vault &amp; audit chain</a>
            <a href={`./method.html${themeSuffix}`}>4 · Corpus &amp; method</a>
          </nav>
        </div>
      </footer>
    </>
  );
}
