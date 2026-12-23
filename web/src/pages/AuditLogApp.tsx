import { useEffect, useState } from 'preact/hooks';
import { WorkbenchShell } from '../chrome.tsx';
import { API_BASE, postJsonApi } from '../load-workbench.ts';
import type {
  AuditEntryInput,
  LiveSandboxState,
  SampleVaultToken,
  WorkbenchDataset,
} from '../types.ts';
import { verifyAuditChainClient } from '../verify-digest.ts';

function shortHash(h: string): string {
  if (h.length <= 14) return h;
  return `${h.slice(0, 8)}…${h.slice(-4)}`;
}

function badgeClassForKind(kind: string): string {
  if (kind.includes('blocked')) return 'badge badge-red';
  if (kind.includes('passed') || kind.includes('restored')) return 'badge badge-ok';
  if (kind.includes('reveal') || kind.includes('replayed')) return 'badge badge-warn';
  return 'badge';
}

export interface AuditBodyProps {
  dataset: WorkbenchDataset | null;
  liveConnected: boolean;
  usingLiveLedger: boolean;
  roleView: 'adjuster' | 'supervisor';
  onRoleChange?: (role: 'adjuster' | 'supervisor') => void;
  tamperSimulated: boolean;
  onTamperToggle?: (sim: boolean) => void;
  chainValid: boolean;
  brokenSeq: number | null;
  vaultTokens: SampleVaultToken[];
  entries: AuditEntryInput[];
  leakReceiptJson: string;
  onSeedLiveP04?: () => void;
  onInjectLiveFault?: () => void;
  onResetLive?: () => void;
}

export function AuditLogBody(props: AuditBodyProps) {
  const {
    liveConnected,
    usingLiveLedger,
    roleView,
    tamperSimulated,
    chainValid,
    brokenSeq,
    vaultTokens,
    entries,
    leakReceiptJson,
  } = props;

  return (
    <>
      <section className="wrap page-banner" aria-labelledby="aud-h1">
        <div className="page-banner-grid">
          <div>
            <p className="eyebrow">Sandbox SQLite Vault &amp; Hash-Chained Ledger</p>
            <h1 id="aud-h1" className="h-page">
              Redacted token vault, chain verification &amp; leak-block receipt
            </h1>
            <p className="lead">
              Synthetic presets persist an append-only SHA-256 + keyed HMAC audit chain in the
              visitor&apos;s isolated sandbox database (
              <span className="mono">v1/&lt;sandbox_id&gt;_&lt;gen&gt;.db</span>). Raw surface spans
              stay redacted by default, demo supervisor reveal is itself audited, and any outbound
              leak attempt halts fail-closed with a permanent block receipt.
            </p>
          </div>
          <div className="badge-row">
            {chainValid ? (
              <span className="badge badge-ok" id="chain-status-badge">
                Chain verified: {entries.length} / {entries.length} SHA-256 links (
                {usingLiveLedger ? 'live SQLite' : 'sample walkthrough'})
              </span>
            ) : (
              <span className="badge badge-red" id="chain-status-badge">
                TAMPER DETECTED at seq #{String(brokenSeq ?? 3).padStart(3, '0')} -&gt; #
                {String(entries.length).padStart(3, '0')}
              </span>
            )}
          </div>
        </div>
      </section>

      <section className="wrap" aria-labelledby="aud-summary-h">
        <h2 id="aud-summary-h" className="sr-only">
          Vault and audit guarantees
        </h2>
        <div className="chain-summary">
          <article className="chain-card">
            <p className="eyebrow">Hash-chain invariant</p>
            <h3 className="h-card">
              Append-only <span className="mono">audit_entry</span> chain
            </h3>
            <p className="muted">
              <span className="mono">
                entry_hash = SHA-256(seq | ts_ms | run_seq | kind | role | counts | payload_sha256 |
                prev_hash)
              </span>{' '}
              anchored at <span className="mono">0000…0000</span>. Verified in browser via WebCrypto.
            </p>
          </article>

          <article className="chain-card">
            <p className="eyebrow">Path A · Synthetic presets</p>
            <h3 className="h-card">
              Per-sandbox SQLite (<span className="mono">WAL</span>, <span className="mono">FULL</span>)
            </h3>
            <p className="muted">
              Allocated lazily on first preset mutation; redacted by default; swept cleanly on
              sandbox reset or lease expiry.
            </p>
          </article>

          <article className="chain-card">
            <p className="eyebrow">Path B · Visitor custom text</p>
            <h3 className="h-card">Zero SQLite · Ephemeral HMAC ring</h3>
            <p className="muted">
              Visitor free text never enters <span className="mono">vault_span</span> or{' '}
              <span className="mono">audit_entry</span>. Only token counts/classes and ephemeral
              HMACs live in bounded RAM.
            </p>
          </article>
        </div>

        <div className="workbench-controls">
          <div className="filter-bar" role="group" aria-label="Sandbox vault role gate">
            <span className="eyebrow">Demo role toggle:</span>
            <button
              type="button"
              id="btn-role-adjuster"
              className={`filter-pill ${roleView === 'adjuster' ? 'is-active' : ''}`}
              aria-pressed={roleView === 'adjuster'}
              onClick={() => props.onRoleChange?.('adjuster')}
            >
              Adjuster view (spans redacted)
            </button>
            <button
              type="button"
              id="btn-role-supervisor"
              className={`filter-pill ${roleView === 'supervisor' ? 'is-active' : ''}`}
              aria-pressed={roleView === 'supervisor'}
              onClick={() => props.onRoleChange?.('supervisor')}
            >
              Claims supervisor (reveal spans)
            </button>
          </div>

          <div className="filter-bar" role="group" aria-label="Hash chain verification mode">
            <span className="eyebrow">WebCrypto check:</span>
            <button
              type="button"
              id="btn-chain-intact"
              className={`filter-pill ${!tamperSimulated ? 'is-active' : ''}`}
              aria-pressed={!tamperSimulated}
              onClick={() => props.onTamperToggle?.(false)}
            >
              Intact SHA-256 chain
            </button>
            <button
              type="button"
              id="btn-chain-tamper"
              className={`filter-pill ${tamperSimulated ? 'is-active' : ''}`}
              aria-pressed={tamperSimulated}
              onClick={() => props.onTamperToggle?.(true)}
            >
              Simulate 1-byte edit at seq #003
            </button>
          </div>
        </div>

        <div className="btn-row mb-16">
          <button
            type="button"
            id="btn-audit-seed-p04"
            className="btn btn-primary"
            disabled={!liveConnected}
            onClick={() => props.onSeedLiveP04?.()}
          >
            Record P-04 in live SQLite vault
          </button>
          <button
            type="button"
            id="btn-audit-fault"
            className="btn"
            disabled={!liveConnected}
            onClick={() => props.onInjectLiveFault?.()}
          >
            probe smuggled literal (HTTP 422)
          </button>
          <button
            type="button"
            id="btn-audit-reset"
            className="btn"
            disabled={!liveConnected}
            onClick={() => props.onResetLive?.()}
          >
            Reset sandbox generation
          </button>
        </div>

        {roleView === 'supervisor' ? (
          <p className="reveal-notice is-visible" role="status">
            SUPERVISOR REVEAL ACTIVE (synthetic preset spans only):{' '}
            {usingLiveLedger
              ? 'POST /api/v1/audit/reveal committed vault_reveal_requested under BEGIN IMMEDIATE.'
              : 'Previewing synthetic P-04 spans (live sandbox offline; connect walkthrough.sh for SQLite reveal).'}
          </p>
        ) : null}

        {!chainValid ? (
          <p className="tamper-alert is-visible" role="alert">
            CHAIN VERIFICATION FAILED: WebCrypto SHA-256 mismatch at seq #
            {String(brokenSeq ?? 3).padStart(3, '0')}; downstream prev_hash links invalidated.
          </p>
        ) : null}
      </section>

      <section className="wrap" aria-labelledby="aud-vault-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">
              Preset vault table (<span className="mono">vault_span</span> ·{' '}
              {usingLiveLedger ? 'live sandbox' : 'sample P-04 walkthrough'})
            </p>
            <h2 id="aud-vault-h" className="h-sec">
              Token-to-span bindings
            </h2>
          </div>
          <p className="muted">
            Keyed HMAC uses per-sandbox 32-byte <span className="mono">hmac_key</span> (never
            unkeyed SHA-256).
          </p>
        </div>

        <div className="data-sheet">
          <div className="table-scroll" role="region" aria-label="Token-to-span bindings table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Token</th>
                  <th scope="col">Entity class</th>
                  <th scope="col">UTF-8 byte offsets</th>
                  <th scope="col">Spans</th>
                  <th scope="col">Keyed span HMAC</th>
                  <th scope="col">Synthetic surface span</th>
                </tr>
              </thead>
              <tbody>
                {vaultTokens.map((vt) => (
                  <tr key={vt.token}>
                    <th scope="row">
                      <span className="tok-pill">{vt.token}</span>
                    </th>
                    <td data-label="Entity class">{vt.entity_class}</td>
                    <td className="mono" data-label="UTF-8 offsets">
                      {vt.offsets.join(', ')}
                    </td>
                    <td className="mono" data-label="Spans">
                      {vt.spans_count}
                    </td>
                    <td className="mono" data-label="Keyed HMAC">
                      {vt.span_hmac}
                    </td>
                    <td data-label="Surface">
                      {roleView === 'supervisor' && vt.surface_text ? (
                        <span className="restored-span">{vt.surface_text}</span>
                      ) : (
                        <span className="mono" aria-label="Redacted in adjuster view">
                          •••••••••••• [redacted]
                        </span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      <section className="wrap" aria-labelledby="aud-chain-h">
        <div className="sec-head">
          <div>
            <p className="eyebrow">
              Hash-chained event ledger (<span className="mono">audit_entry</span>)
            </p>
            <h2 id="aud-chain-h" className="h-sec">
              Ordered proxy &amp; boundary events
            </h2>
          </div>
          <p className="muted">
            Every row&apos;s <span className="mono">entry_hash</span> commits to{' '}
            <span className="mono">prev_hash</span>.
          </p>
        </div>

        <div className="data-sheet">
          <div className="table-scroll" role="region" aria-label="Ordered hash-chained audit events table" tabIndex={0}>
            <table className="data-table">
              <thead>
                <tr>
                  <th scope="col">Seq</th>
                  <th scope="col">Event kind</th>
                  <th scope="col">Role / run</th>
                  <th scope="col">Summary (zero raw PII)</th>
                  <th scope="col">prev_hash</th>
                  <th scope="col">entry_hash</th>
                </tr>
              </thead>
              <tbody>
                {entries.map((e) => {
                  const tamperedRow = !chainValid && brokenSeq !== null && e.seq >= brokenSeq;
                  return (
                    <tr key={e.seq} className={tamperedRow ? 'row-tampered' : undefined}>
                      <th scope="row" className="mono">
                        #{String(e.seq).padStart(3, '0')}
                      </th>
                      <td data-label="Event kind">
                        <span className={badgeClassForKind(e.event_kind)}>{e.event_kind}</span>
                      </td>
                      <td className="mono" data-label="Role / run">
                        {e.actor_role} · run {e.run_seq ?? 0}
                      </td>
                      <td data-label="Summary">{e.summary ?? e.counts_json}</td>
                      <td className="mono" data-label="prev_hash">
                        {shortHash(e.prev_hash)}
                      </td>
                      <td className="mono" data-label="entry_hash">
                        {shortHash(e.entry_hash)}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="leak-receipt-sheet" aria-labelledby="leak-rec-h">
          <div>
            <p className="eyebrow eyebrow-accent">
              Fail-Closed Leak-Block Receipt (CLM-FAULT-09)
            </p>
            <h3 id="leak-rec-h" className="h-sec mt-6">
              What happens if a primary rule misses an identifier
            </h3>
            <p className="muted mt-10">
              In CI fault-injection control <span className="mono">CLM-FAULT-09</span>, primary SSN
              detection is disabled on synthetic claim <span className="mono">P-04</span>. Before
              any bundle lookup or rules step executes, the separate lexical leak scanner catches
              the unmasked 3-2-4 SSN pattern:
            </p>
            <ul className="leak-list">
              <li>
                <strong>1. Immediate halt:</strong> Returns{' '}
                <span className="mono">HTTP 422 · outbound_leak_blocked</span>.
              </li>
              <li>
                <strong>2. Zero boundary egress:</strong>{' '}
                <span className="mono">bytes_crossed_model_boundary = 0</span>.
              </li>
              <li>
                <strong>3. Non-identifying receipt:</strong> Never writes the raw identifier into
                error logs.
              </li>
            </ul>
          </div>
          <div>
            <pre className="code-block">{leakReceiptJson}</pre>
          </div>
        </div>
      </section>
    </>
  );
}

export function AuditLogView(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  const sample = props.dataset?.sample_audit;
  return (
    <WorkbenchShell
      active="audit-log"
      dataset={props.dataset}
      live={props.live}
      integrityError={props.integrityError}
      showOfflineBanner={!props.live.connected}
    >
      <AuditLogBody
        dataset={props.dataset}
        liveConnected={props.live.connected}
        usingLiveLedger={false}
        roleView="adjuster"
        tamperSimulated={false}
        chainValid={true}
        brokenSeq={null}
        vaultTokens={sample?.vault_tokens ?? []}
        entries={sample?.audit_entries ?? []}
        leakReceiptJson={JSON.stringify(sample?.leak_receipt ?? {}, null, 2)}
      />
    </WorkbenchShell>
  );
}

export function AuditLogApp(props: {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError?: string | null;
}) {
  const sample = props.dataset?.sample_audit;
  const [liveState, setLiveState] = useState(props.live);
  const [usingLiveLedger, setUsingLiveLedger] = useState(false);
  const [roleView, setRoleView] = useState<'adjuster' | 'supervisor'>('adjuster');
  const [tamperSimulated, setTamperSimulated] = useState(false);
  const [liveEntries, setLiveEntries] = useState<AuditEntryInput[]>([]);
  const [liveVault, setLiveVault] = useState<SampleVaultToken[]>([]);
  const [liveReceipt, setLiveReceipt] = useState<Record<string, unknown> | null>(null);
  const [chainCheck, setChainCheck] = useState<{ valid: boolean; brokenSeq: number | null }>({
    valid: true,
    brokenSeq: null,
  });

  const baseEntries = usingLiveLedger ? liveEntries : (sample?.audit_entries ?? []);
  const activeEntries = tamperSimulated
    ? baseEntries.map((row) =>
        row.seq === 3 ? { ...row, counts_json: '{"tampered":1}' } : row,
      )
    : baseEntries;

  useEffect(() => {
    void verifyAuditChainClient(activeEntries).then(setChainCheck);
  }, [tamperSimulated, usingLiveLedger, liveEntries]);

  async function refreshLiveAudit(revealAfter: boolean) {
    const res = await fetch(`${API_BASE}/audit`, { credentials: 'same-origin' });
    if (!res.ok) return;
    const doc = (await res.json()) as Record<string, unknown>;
    const entriesRaw = (doc.audit_entries as AuditEntryInput[]) ?? [];
    if (entriesRaw.length === 0) {
      setUsingLiveLedger(false);
      setLiveEntries([]);
      setLiveVault([]);
      return;
    }
    const spansRaw =
      (doc.vault_spans as Array<{
        token: string;
        entity_class: string;
        byte_start: number;
        byte_end: number;
        span_hmac: string;
      }>) ?? [];
    const grouped = new Map<string, SampleVaultToken>();
    for (const sp of spansRaw) {
      const cur = grouped.get(sp.token) ?? {
        token: sp.token,
        entity_class: sp.entity_class,
        offsets: [],
        spans_count: 0,
        span_hmac: sp.span_hmac,
        surface_text: '',
      };
      cur.offsets.push(`${sp.byte_start}..${sp.byte_end}`);
      cur.spans_count += 1;
      grouped.set(sp.token, cur);
    }
    if (revealAfter) {
      const rev = await postJsonApi('/audit/reveal', { role: 'supervisor' });
      if (rev.status === 200) {
        const revSpans =
          (rev.data.vault_spans as Array<{ token: string; surface_text: string }>) ?? [];
        for (const rs of revSpans) {
          const item = grouped.get(rs.token);
          if (item) item.surface_text = rs.surface_text;
        }
        const res2 = await fetch(`${API_BASE}/audit`, { credentials: 'same-origin' });
        if (res2.ok) {
          const doc2 = (await res2.json()) as Record<string, unknown>;
          setLiveEntries((doc2.audit_entries as AuditEntryInput[]) ?? entriesRaw);
        }
      }
    } else {
      setLiveEntries(entriesRaw);
    }
    setLiveVault([...grouped.values()]);
    setUsingLiveLedger(true);
    setLiveState({ ...liveState, generation: Number(doc.generation ?? liveState.generation) });
  }

  useEffect(() => {
    if (liveState.connected && liveState.sessionPresent) {
      void refreshLiveAudit(false);
    }
  }, []);

  async function handleRoleChange(nextRole: 'adjuster' | 'supervisor') {
    setRoleView(nextRole);
    if (nextRole === 'supervisor' && usingLiveLedger && liveState.connected) {
      await refreshLiveAudit(true);
    }
  }

  return (
    <WorkbenchShell
      active="audit-log"
      dataset={props.dataset}
      live={liveState}
      integrityError={props.integrityError}
      showOfflineBanner={!liveState.connected}
    >
      <AuditLogBody
        dataset={props.dataset}
        liveConnected={liveState.connected}
        usingLiveLedger={usingLiveLedger}
        roleView={roleView}
        onRoleChange={(r) => void handleRoleChange(r)}
        tamperSimulated={tamperSimulated}
        onTamperToggle={setTamperSimulated}
        chainValid={chainCheck.valid}
        brokenSeq={chainCheck.brokenSeq}
        vaultTokens={usingLiveLedger ? liveVault : (sample?.vault_tokens ?? [])}
        entries={activeEntries}
        leakReceiptJson={JSON.stringify(
          liveReceipt ?? sample?.leak_receipt ?? {},
          null,
          2,
        )}
        onSeedLiveP04={() => {
          void postJsonApi('/presets/P-04/run', {}).then(() =>
            refreshLiveAudit(roleView === 'supervisor'),
          );
        }}
        onInjectLiveFault={() => {
          void postJsonApi('/custom/mask-preview', {
            text: 'Note from claimant: [SSN_384009182] is my number.',
          }).then((r) => {
            if (r.status === 422) setLiveReceipt(r.data);
          });
        }}
        onResetLive={() => {
          void postJsonApi('/reset', {}).then(() => {
            setUsingLiveLedger(false);
            setRoleView('adjuster');
            setLiveReceipt(null);
            setLiveEntries([]);
            setLiveVault([]);
          });
        }}
      />
    </WorkbenchShell>
  );
}
