import { useState } from 'preact/hooks';
import { WorkbenchShell } from '../chrome.tsx';
import { sliceSurfaceSegments, tokenizeHighlightSegments } from '../highlight.ts';
import { postJsonApi } from '../load-workbench.ts';
import type {
  LiveSandboxState,
  PresetWalkthroughItem,
  WorkbenchDataset,
} from '../types.ts';

const DEFAULT_VISITOR_TEXT =
  'Claim WGM-CLM-2026-55102: Insured Clara H. Lindstrom (DOB 1984-07-19, SSN 472-00-6104) called from (414) 555-0177 and clara.lindstrom@example.invalid regarding hail damage. Literal test: [SSN_01].';
const DEFAULT_VISITOR_MASKED =
  'Claim [CLM_01]: Insured [PER_01] (DOB [DOB_01], SSN [SSN_01]) called from [PHN_01] and [EMAIL_01] regarding hail damage. Literal test: [\\SSN_01].';
const DEFAULT_VISITOR_RULES =
  'INTAKE_RULE_V1 :: claim=[CLM_01] | party=[PER_01] | dob=[DOB_01] | tax_token=[SSN_01] | contact=[PHN_01], [EMAIL_01]';
const DEFAULT_VISITOR_RESTORED =
  'INTAKE_RULE_V1 :: claim=WGM-CLM-2026-55102 | party=Clara H. Lindstrom | dob=1984-07-19 | tax_token=472-00-6104 | contact=(414) 555-0177, clara.lindstrom@example.invalid';
const DEFAULT_GATE_BADGE =
  'Heuristic gate: 6 vault + 9 lexical checks (uncued OOD prose not guaranteed)';

const SPOOF_SAMPLE =
  'Claim WGM-CLM-2026-90411: Claimant Jonas R. Lindqvist (SSN 381-00-7742, DOB 1975-11-03) wrote literal "[PER_01]" and "[SSN_01]" in remarks; reply to jonas.lindqvist@example.invalid.';

const OOD_BLINDSPOT_SAMPLE =
  'Spoke with jamal washington this morning; born on the fourth of July, 1976; rental at 12 Rue de Rivoli, 75001 Paris.';

const FALLBACK_P04: PresetWalkthroughItem = {
  preset_id: 'P-04',
  stratum: 'fnol_clean',
  stratum_label: 'Structured FNOL intake',
  title: 'Auto + bodily injury',
  raw_text:
    'FNOL intake under WGM-CLM-2026-08419 (loss date 2026-11-02, distinct from insured DOB 1978-03-14). Insured claimant Elena V. Marlowe (SSN 384-00-9182) reported rear-impact collision near 742 N. Plankinton Ave, Apt 4B, Milwaukee, WI 53203.\nEmergency cervical evaluation logged under chart MRN-8830419. Reach Elena V. Marlowe at (414) 555-0193 or e.marlowe78@example.invalid; authorized medical-pay ACH instruction on file: ABA 075000022 / Acct 4401992831.',
  raw_sha256: '',
  masked_text:
    'FNOL intake under [CLM_01] (loss date 2026-11-02, distinct from insured DOB [DOB_01]). Insured claimant [PER_01] (SSN [SSN_01]) reported rear-impact collision near [ADDR_01].\nEmergency cervical evaluation logged under chart [MED_01]. Reach [PER_01] at [PHN_01] or [EMAIL_01]; authorized medical-pay ACH instruction on file: [BANK_01].',
  masked_sha256: '',
  outbound_masked_note:
    'Adjuster Triage Summary ([CLM_01]): Open bodily-injury and collision reserve for insured [PER_01] following 2026-11-02 rear-impact loss at [ADDR_01].\nNext Actions: Request cervical discharge packet referencing [MED_01]; send coverage confirmation to [EMAIL_01] (backup [PHN_01]); hold med-pay disbursement to [BANK_01] pending invoice match.',
  restored_note:
    'Adjuster Triage Summary (WGM-CLM-2026-08419): Open bodily-injury and collision reserve for insured Elena V. Marlowe following 2026-11-02 rear-impact loss at 742 N. Plankinton Ave, Apt 4B, Milwaukee, WI 53203.\nNext Actions: Request cervical discharge packet referencing MRN-8830419; send coverage confirmation to e.marlowe78@example.invalid (backup (414) 555-0193); hold med-pay disbursement to ABA 075000022 / Acct 4401992831 pending invoice match.',
  restored_sha256: '',
  unique_entities: 9,
  total_spans: 10,
  resolved_tokens: 7,
  class_counts: { PER: 1, SSN: 1, CLM: 1, DOB: 1, PHN: 1, EMAIL: 1, ADDR: 1, BANK: 1, MED: 1 },
  raw_surfaces: [
    'WGM-CLM-2026-08419',
    '1978-03-14',
    'Elena V. Marlowe',
    '384-00-9182',
    '742 N. Plankinton Ave, Apt 4B, Milwaukee, WI 53203',
    'MRN-8830419',
    '(414) 555-0193',
    'e.marlowe78@example.invalid',
    'ABA 075000022 / Acct 4401992831',
  ],
};

function HighlightedSurfaceText(props: {
  text: string;
  surfaces: ReadonlyArray<string>;
  spanClass: string;
}) {
  const segs = sliceSurfaceSegments(props.text, props.surfaces);
  return (
    <p className="pre-wrap">
      {segs.map((seg, i) =>
        seg.kind === 'surface' ? (
          <span key={i} className={props.spanClass}>
            {seg.text}
          </span>
        ) : (
          seg.text
        ),
      )}
    </p>
  );
}

function HighlightedTokenText(props: { text: string }) {
  const segs = tokenizeHighlightSegments(props.text);
  return (
    <p className="pre-wrap">
      {segs.map((seg, i) =>
        seg.kind === 'token' ? (
          <span key={i} className="tok-inline">
            {seg.text}
          </span>
        ) : (
          seg.text
        ),
      )}
    </p>
  );
}

export type GateBadgeTone = 'neutral' | 'warn' | 'error';

export interface InspectorStateProps {
  dataset: WorkbenchDataset | null;
  liveConnected: boolean;
  selectedPresetId: string;
  onSelectPreset?: (id: string) => void;
  onRunLivePreset?: () => void;
  livePresetStatus: string | null;
  visitorText: string;
  onVisitorTextChange?: (val: string) => void;
  onRunVisitor?: () => void;
  onLoadSpoof?: () => void;
  onLoadBlindspot?: () => void;
  visitorMasked: string;
  visitorRules: string;
  visitorRestored: string;
  visitorGateBadge: string;
  visitorGateTone: GateBadgeTone;
  visitorRtBadge: string;
}

export function InspectorBody(props: InspectorStateProps) {
  const presets = props.dataset?.presets ?? [FALLBACK_P04];
  const current =
    presets.find((p) => p.preset_id === props.selectedPresetId) ??
    presets.find((p) => p.preset_id === 'P-04') ??
    presets[0];
  const recorded = props.dataset?.bundle.recorded ?? false;
  const bundleLabel = props.dataset?.bundle.label ?? 'Sample data · not a model run';
  const bundleSchema = props.dataset?.bundle.schema ?? 'field.example-run.v1';
  const ood = props.dataset?.ood_eval?.ood;
  const oodNote = ood
    ? `${ood.targets_masked}/${ood.targets_total} (${(ood.target_recall.point * 100).toFixed(1)}%) OOD recall · ${ood.leaked_items}/${ood.items_total} OOD snippets leaked`
    : '61/87 (70.1%) OOD recall · 14/62 OOD snippets leaked';
  const byteLen = new TextEncoder().encode(props.visitorText).length;
  const gateBadgeClass =
    props.visitorGateTone === 'error'
      ? 'badge badge-red'
      : props.visitorGateTone === 'warn'
        ? 'badge badge-warn'
        : 'badge';

  return (
    <>
      <section className="wrap page-banner" aria-labelledby="ins-h1">
        <div className="page-banner-grid">
          <div>
            <p className="eyebrow">4-Pane Boundary Trace &amp; Visitor Test Box</p>
            <h1 id="ins-h1" className="h-page">
              Live deterministic masking &amp; exact byte restoration
            </h1>
            <p className="lead">
              Inspect every byte before and after the model boundary across all 24 synthetic claim
              presets, or test custom visitor text against the RE2 rules and lexical gate with zero
              model calls and zero visitor bytes written to disk.
            </p>
          </div>
          <div className="badge-row">
            <span className="badge badge-navy" data-fact="bundle.schema">
              {bundleSchema}
            </span>
            <span className={`badge ${recorded ? 'badge-ok' : 'badge-warn'}`}>{bundleLabel}</span>
          </div>
        </div>
      </section>

      <section className="wrap" aria-labelledby="ins-trace-h">
        <div className="workbench-controls">
          <div className="filter-bar" role="group" aria-label="Select synthetic claim preset">
            <span className="eyebrow">Showcase:</span>
            {(
              [
                ['P-04', 'P-04 · Auto + bodily injury'],
                ['P-11', 'P-11 · OCR-split SSN + ACH'],
                ['P-19', 'P-19 · Literal [SSN_01] escape'],
              ] as const
            ).map(([pid, lbl]) => (
              <button
                key={pid}
                type="button"
                id={`btn-preset-${pid.toLowerCase()}`}
                className={`filter-pill ${current.preset_id === pid ? 'is-active' : ''}`}
                aria-pressed={current.preset_id === pid}
                onClick={() => props.onSelectPreset?.(pid)}
              >
                {lbl}
              </button>
            ))}
            <label className="sr-only" htmlFor="preset-select">
              Select any of 24 synthetic claim presets
            </label>
            <select
              id="preset-select"
              className="preset-select mono"
              value={current.preset_id}
              onChange={(e) => props.onSelectPreset?.((e.target as HTMLSelectElement).value)}
            >
              {presets.map((p) => (
                <option key={p.preset_id} value={p.preset_id}>
                  {p.preset_id} · {p.title}
                </option>
              ))}
            </select>
          </div>

          <div className="btn-row">
            <button
              type="button"
              id="btn-run-preset"
              className="btn btn-primary"
              disabled={!props.liveConnected}
              onClick={() => props.onRunLivePreset?.()}
            >
              Run {current.preset_id} in live sandbox
            </button>
            {props.livePresetStatus ? (
              <span className="badge badge-ok" id="live-preset-status">
                {props.livePresetStatus}
              </span>
            ) : null}
          </div>
        </div>

        <h2 id="ins-trace-h" className="sr-only">
          Four-pane boundary trace
        </h2>

        <div className="preset-trace is-visible four-pane">
          <article className="pane">
            <header className="pane-head">
              <span className="pane-step">
                <span className="pane-num">1</span>1. Raw synthetic claim intake
              </span>
              <span className="badge">Trust Zone · Preset {current.preset_id}</span>
            </header>
            <div className="pane-body">
              <HighlightedSurfaceText
                text={current.raw_text}
                surfaces={current.raw_surfaces}
                spanClass="raw-span"
              />
            </div>
            <footer className="pane-foot">
              <span>
                {current.unique_entities} unique entities ({current.total_spans} total spans)
              </span>
              <span>Stratum: {current.stratum_label}</span>
            </footer>
          </article>

          <article className="pane pane-boundary">
            <header className="pane-head">
              <span className="pane-step">
                <span className="pane-num">2</span>2. Masked outbound payload
              </span>
              <span className="badge badge-navy">Preset in-dist · 0 gold-span leaks</span>
            </header>
            <div className="pane-body">
              <HighlightedTokenText text={current.masked_text} />
            </div>
            <footer className="pane-foot">
              <span>Gate: {current.unique_entities} vault canaries + 9 lexical checks</span>
              <span>Round-trip check: exact UTF-8</span>
            </footer>
          </article>

          <article className="pane pane-boundary">
            <header className="pane-head">
              <span className="pane-step">
                <span className="pane-num">3</span>3. Outbound draft on masked tokens
              </span>
              <span className={`badge ${recorded ? 'badge-ok' : 'badge-warn'}`}>
                {bundleLabel}
              </span>
            </header>
            <div className="pane-body">
              <HighlightedTokenText text={current.outbound_masked_note} />
            </div>
            <footer className="pane-foot">
              <span>Envelope: {bundleSchema} (llm.chat.v1)</span>
              <span>0 raw preset canaries in bodies/</span>
            </footer>
          </article>

          <article className="pane">
            <header className="pane-head">
              <span className="pane-step">
                <span className="pane-num">4</span>4. Restored adjuster note
              </span>
              <span className="badge badge-ok">Trust Zone · Byte-exact restore</span>
            </header>
            <div className="pane-body">
              <HighlightedSurfaceText
                text={current.restored_note}
                surfaces={current.raw_surfaces}
                spanClass="restored-span"
              />
            </div>
            <footer className="pane-foot">
              <span>
                {current.resolved_tokens} / {current.resolved_tokens} outbound tokens resolved
              </span>
              <span>0 unknown or altered placeholders</span>
            </footer>
          </article>
        </div>
      </section>

      <section className="wrap" aria-labelledby="visitor-h">
        <div className="visitor-box">
          <header className="visitor-head">
            <div>
              <p className="eyebrow">Path B · Untrusted Custom Input Workbench</p>
              <h2 id="visitor-h" className="h-sec">
                Visitor deterministic masking &amp; restoration preview
              </h2>
            </div>
            <div className="badge-row">
              <span className="badge badge-navy">
                Deterministic masking only · no model runs on visitor text
              </span>
              <span className="badge badge-warn">
                Visitor-supplied text · processed temporarily
              </span>
            </div>
          </header>

          <p className="muted mt-12">
            Enter synthetic sample text below (do not paste real personal data).{' '}
            <span className="mono">POST /api/v1/custom/mask-preview</span> enforces a{' '}
            <span className="mono" data-fact="corpus.custom_ceiling">
              2,048 bytes (2 KiB)
            </span>{' '}
            ceiling in RAM (<span className="mono">Cache-Control: no-store</span>,{' '}
            <span className="mono">LimitCORE=0</span>, zero vault SQLite writes).{' '}
            <strong>Scope caveat:</strong> rule-based US regexes + heuristic lexical checks achieved{' '}
            <span className="mono">{oodNote}</span>; uncued names, spoken dates, and non-US
            addresses are not caught without a statistical NER layer.
          </p>

          <div className="visitor-grid">
            <div className="visitor-input-col">
              <label className="visitor-label" htmlFor="v-input">
                Synthetic visitor test input (UTF-8, max 2,048 bytes)
              </label>
              <textarea
                id="v-input"
                className="visitor-textarea"
                disabled={!props.liveConnected}
                value={props.visitorText}
                onInput={(e) => props.onVisitorTextChange?.((e.target as HTMLTextAreaElement).value)}
              />
              <div className="visitor-meta-row">
                <span id="v-bytes">{byteLen.toLocaleString('en-US')} / 2,048 UTF-8 bytes</span>
                <span>Browser storage: none · Vault SQLite bytes: 0</span>
              </div>
              <div className="btn-row">
                <button
                  type="button"
                  className="btn btn-primary"
                  id="v-run"
                  disabled={!props.liveConnected}
                  onClick={() => props.onRunVisitor?.()}
                >
                  Run deterministic mask &amp; restore
                </button>
                <button
                  type="button"
                  className="btn"
                  id="v-sample-spoof"
                  disabled={!props.liveConnected}
                  onClick={() => props.onLoadSpoof?.()}
                >
                  Load [SSN_01] escape sample
                </button>
                <button
                  type="button"
                  className="btn"
                  id="v-sample-ood"
                  disabled={!props.liveConnected}
                  onClick={() => props.onLoadBlindspot?.()}
                >
                  Load OOD blind-spot sample
                </button>
              </div>
            </div>

            <div className="visitor-out-col" aria-live="polite">
              <div className="mini-stage">
                <div className="mini-stage-h">
                  <span>A · Masked text + bijective escaping</span>
                  <span className={gateBadgeClass} id="v-gate-badge">
                    {props.visitorGateBadge}
                  </span>
                </div>
                <pre id="v-masked">{props.visitorMasked}</pre>
              </div>

              <div className="mini-stage">
                <div className="mini-stage-h">
                  <span>B · Deterministic structured-claim rules template</span>
                  <span className="badge">Not a model run</span>
                </div>
                <pre id="v-rules">{props.visitorRules}</pre>
              </div>

              <div className="mini-stage">
                <div className="mini-stage-h">
                  <span>C · Exact byte-restored output + input round-trip check</span>
                  <span id="v-rt-badge" className="mono">
                    {props.visitorRtBadge}
                  </span>
                </div>
                <pre id="v-restored">{props.visitorRestored}</pre>
              </div>
            </div>
          </div>
        </div>
      </section>
    </>
  );
}

export function InspectorView(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  return (
    <WorkbenchShell
      active="inspector"
      dataset={props.dataset}
      live={props.live}
      integrityError={props.integrityError}
      showOfflineBanner={!props.live.connected}
    >
      <InspectorBody
        dataset={props.dataset}
        liveConnected={props.live.connected}
        selectedPresetId="P-04"
        livePresetStatus={null}
        visitorText={DEFAULT_VISITOR_TEXT}
        visitorMasked={DEFAULT_VISITOR_MASKED}
        visitorRules={DEFAULT_VISITOR_RULES}
        visitorRestored={DEFAULT_VISITOR_RESTORED}
        visitorGateBadge={DEFAULT_GATE_BADGE}
        visitorGateTone="neutral"
        visitorRtBadge="Round-trip: exact byte match"
      />
    </WorkbenchShell>
  );
}

export function InspectorApp(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  const [selectedPresetId, setSelectedPresetId] = useState('P-04');
  const [liveState, setLiveState] = useState(props.live);
  const [livePresetStatus, setLivePresetStatus] = useState<string | null>(null);
  const [visitorText, setVisitorText] = useState(DEFAULT_VISITOR_TEXT);
  const [visitorMasked, setVisitorMasked] = useState(DEFAULT_VISITOR_MASKED);
  const [visitorRules, setVisitorRules] = useState(DEFAULT_VISITOR_RULES);
  const [visitorRestored, setVisitorRestored] = useState(DEFAULT_VISITOR_RESTORED);
  const [visitorGateBadge, setVisitorGateBadge] = useState(DEFAULT_GATE_BADGE);
  const [visitorGateTone, setVisitorGateTone] = useState<GateBadgeTone>('neutral');
  const [visitorRtBadge, setVisitorRtBadge] = useState('Round-trip: exact byte match');

  async function handleRunLivePreset() {
    const res = await postJsonApi(`/presets/${selectedPresetId}/run`, {});
    if (res.status === 200) {
      const gen = Number(res.data.generation ?? liveState.generation);
      const rSeq = Number(res.data.run_seq ?? 1);
      setLiveState({ ...liveState, sessionPresent: true, generation: gen });
      setLivePresetStatus(`Sandbox gen #${gen} · run #${rSeq} committed`);
    } else {
      setLivePresetStatus(`HTTP ${res.status} · ${String(res.data.error ?? 'error')}`);
    }
  }

  async function runCustomText(textToRun: string) {
    const byteLen = new TextEncoder().encode(textToRun).length;
    if (byteLen > 2048) {
      setVisitorGateBadge('HTTP 413 · body_too_large');
      setVisitorGateTone('error');
      setVisitorMasked('Refused before parsing: custom visitor input exceeds 2,048-byte ceiling.');
      setVisitorRules('Halted.');
      setVisitorRestored('Halted.');
      setVisitorRtBadge('Refused (> 2,048 B)');
      return;
    }
    const res = await postJsonApi('/custom/mask-preview', { text: textToRun });
    if (res.status === 200) {
      const spans = Number(res.data.spans_masked ?? 0);
      const vObj = (res.data.leak_gate_verdict as Record<string, unknown> | undefined) ?? {};
      const canaries = Number(vObj.vault_canaries_checked ?? 0);
      const rules = Number(vObj.residual_rules_checked ?? 9);
      if (spans === 0 && textToRun.trim().length > 0) {
        setVisitorGateBadge(
          `0 spans matched · ${rules} lexical checks passed (uncued PII can leak — see Limits)`,
        );
        setVisitorGateTone('warn');
      } else {
        setVisitorGateBadge(
          `Heuristic gate: ${canaries} vault + ${rules} lexical checks (${spans} masked; uncued prose not guaranteed)`,
        );
        setVisitorGateTone('neutral');
      }
      setVisitorMasked(String(res.data.masked_text ?? ''));
      setVisitorRules(String(res.data.rules_template_masked ?? ''));
      setVisitorRestored(String(res.data.restored_rules_output ?? ''));
      setVisitorRtBadge(
        res.data.roundtrip_exact ? 'Round-trip: exact byte match' : 'Round-trip: MISMATCH',
      );
    } else {
      const ruleSuffix = res.data.residual_rule_id
        ? ` (${String(res.data.residual_rule_id)})`
        : '';
      setVisitorGateBadge(`HTTP ${res.status} · ${String(res.data.error ?? 'blocked')}${ruleSuffix}`);
      setVisitorGateTone('error');
      setVisitorMasked('Blocked fail-closed before outbound rules step: 0 bytes forwarded.');
      setVisitorRules('Halted.');
      setVisitorRestored('Halted.');
      setVisitorRtBadge('Halted (422)');
    }
  }

  return (
    <WorkbenchShell
      active="inspector"
      dataset={props.dataset}
      live={liveState}
      integrityError={props.integrityError}
      showOfflineBanner={!liveState.connected}
    >
      <InspectorBody
        dataset={props.dataset}
        liveConnected={liveState.connected}
        selectedPresetId={selectedPresetId}
        onSelectPreset={setSelectedPresetId}
        onRunLivePreset={() => void handleRunLivePreset()}
        livePresetStatus={livePresetStatus}
        visitorText={visitorText}
        onVisitorTextChange={setVisitorText}
        onRunVisitor={() => void runCustomText(visitorText)}
        onLoadSpoof={() => {
          setVisitorText(SPOOF_SAMPLE);
          void runCustomText(SPOOF_SAMPLE);
        }}
        onLoadBlindspot={() => {
          setVisitorText(OOD_BLINDSPOT_SAMPLE);
          void runCustomText(OOD_BLINDSPOT_SAMPLE);
        }}
        visitorMasked={visitorMasked}
        visitorRules={visitorRules}
        visitorRestored={visitorRestored}
        visitorGateBadge={visitorGateBadge}
        visitorGateTone={visitorGateTone}
        visitorRtBadge={visitorRtBadge}
      />
    </WorkbenchShell>
  );
}
