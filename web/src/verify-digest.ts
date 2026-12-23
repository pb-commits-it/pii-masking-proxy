import type { AuditEntryInput } from './types.ts';

const encoder = new TextEncoder();

export async function sha256HexBytes(
  bytes: Uint8Array,
  subtleImpl: SubtleCrypto = globalThis.crypto.subtle,
): Promise<string> {
  const copy = new Uint8Array(bytes.byteLength);
  copy.set(bytes);
  const hashBuf = await subtleImpl.digest('SHA-256', copy);
  const arr = new Uint8Array(hashBuf);
  let hex = '';
  for (let i = 0; i < arr.length; i += 1) {
    hex += arr[i].toString(16).padStart(2, '0');
  }
  return hex;
}

export async function sha256HexText(
  text: string,
  subtleImpl: SubtleCrypto = globalThis.crypto.subtle,
): Promise<string> {
  return sha256HexBytes(encoder.encode(text), subtleImpl);
}

export async function computeAuditEntryHashHex(
  row: Omit<AuditEntryInput, 'entry_hash' | 'summary'>,
  subtleImpl: SubtleCrypto = globalThis.crypto.subtle,
): Promise<string> {
  const material = `${row.seq}|${row.ts_ms}|${row.run_seq ?? 0}|${row.event_kind}|${row.actor_role}|${row.counts_json}|${row.payload_sha256}|${row.prev_hash}`;
  return sha256HexText(material, subtleImpl);
}

export async function verifyAuditChainClient(
  entries: ReadonlyArray<AuditEntryInput>,
  subtleImpl: SubtleCrypto = globalThis.crypto.subtle,
): Promise<{ valid: boolean; brokenSeq: number | null }> {
  let expectedPrev = '0'.repeat(64);
  for (let i = 0; i < entries.length; i += 1) {
    const row = entries[i];
    const expectedSeq = i + 1;
    if (row.seq !== expectedSeq || row.prev_hash !== expectedPrev) {
      return { valid: false, brokenSeq: row.seq };
    }
    const recomputed = await computeAuditEntryHashHex(row, subtleImpl);
    if (recomputed !== row.entry_hash) {
      return { valid: false, brokenSeq: row.seq };
    }
    expectedPrev = recomputed;
  }
  return { valid: true, brokenSeq: null };
}
