import { describe, expect, it } from 'vitest';
import {
  computeAuditEntryHashHex,
  sha256HexBytes,
  verifyAuditChainClient,
} from '../src/verify-digest.ts';
import { tokenizeHighlightSegments } from '../src/highlight.ts';
import { renderPageHtml } from '../src/prerender-entry.tsx';

describe('slice 6 workbench WebCrypto digest, audit chain, and SSR prerender', () => {
  it('computes WebCrypto SHA-256 and detects 1-byte audit chain tamper', async () => {
    const emptySha = await sha256HexBytes(new Uint8Array(0));
    expect(emptySha).toBe(
      'e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855',
    );

    const genesis = '0'.repeat(64);
    const h1 = await computeAuditEntryHashHex({
      seq: 1,
      ts_ms: 1700000000000,
      run_seq: 1,
      event_kind: 'inbound_masked',
      actor_role: 'adjuster',
      counts_json: '{"spans":10}',
      payload_sha256: 'a'.repeat(64),
      prev_hash: genesis,
    });
    const h2 = await computeAuditEntryHashHex({
      seq: 2,
      ts_ms: 1700000000010,
      run_seq: 1,
      event_kind: 'outbound_leak_gate_passed',
      actor_role: 'proxy_gate',
      counts_json: '{"leaks":0}',
      payload_sha256: 'b'.repeat(64),
      prev_hash: h1,
    });
    const chain = [
      {
        seq: 1,
        ts_ms: 1700000000000,
        run_seq: 1,
        event_kind: 'inbound_masked',
        actor_role: 'adjuster',
        counts_json: '{"spans":10}',
        payload_sha256: 'a'.repeat(64),
        prev_hash: genesis,
        entry_hash: h1,
      },
      {
        seq: 2,
        ts_ms: 1700000000010,
        run_seq: 1,
        event_kind: 'outbound_leak_gate_passed',
        actor_role: 'proxy_gate',
        counts_json: '{"leaks":0}',
        payload_sha256: 'b'.repeat(64),
        prev_hash: h1,
        entry_hash: h2,
      },
    ];
    const okRes = await verifyAuditChainClient(chain);
    expect(okRes).toEqual({ valid: true, brokenSeq: null });

    const tampered = [chain[0], { ...chain[1], event_kind: 'tampered' }];
    const badRes = await verifyAuditChainClient(tampered);
    expect(badRes).toEqual({ valid: false, brokenSeq: 2 });
  });

  it('slices token highlight segments without HTML injection', () => {
    const segs = tokenizeHighlightSegments(
      'Claim [CLM_01] literal [\\SSN_01] <script>alert(1)</script>',
    );
    expect(segs.some((s) => s.kind === 'token' && s.text === '[CLM_01]')).toBe(true);
    expect(segs.some((s) => s.kind === 'token' && s.text === '[\\SSN_01]')).toBe(true);
    expect(segs.map((s) => s.text).join('')).toContain('<script>alert(1)</script>');
  });

  it('SSR-prerenders all 4 screens with Demo plates and Sample data honesty label', () => {
    for (const screen of ['overview', 'inspector', 'audit-log', 'method'] as const) {
      const html = renderPageHtml(screen, null);
      expect(html).toContain('Weatherglass Mutual');
      expect(html).toContain('Demo · fictional client');
      expect(html).toContain('Sample data · not a model run');
    }
  });
});
