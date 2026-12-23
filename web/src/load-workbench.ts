import type { LiveSandboxState, WorkbenchDataset } from './types.ts';
import { sha256HexBytes } from './verify-digest.ts';

export const API_BASE = '/claims/pii-masking-proxy/api/v1';

export interface WorkbenchPins {
  datasetSha256: string;
  latestSha256: string;
}

export interface LoadedWorkbench {
  dataset: WorkbenchDataset | null;
  live: LiveSandboxState;
  integrityError: string | null;
}

function readMetaPin(name: string, fallback: string): string {
  if (typeof document !== 'undefined') {
    const el = document.querySelector(`meta[name="${name}"]`);
    const content = el?.getAttribute('content') ?? '';
    if (content) return content;
  }
  return fallback;
}

export async function loadWorkbench(opts?: {
  fetchFn?: typeof fetch;
  subtleImpl?: SubtleCrypto;
  pins?: WorkbenchPins;
  probeLiveApi?: boolean;
  allowUnpinnedForTest?: boolean;
}): Promise<LoadedWorkbench> {
  const fetchFn = opts?.fetchFn ?? globalThis.fetch.bind(globalThis);
  const subtle = opts?.subtleImpl ?? globalThis.crypto.subtle;
  const pins: WorkbenchPins = opts?.pins ?? {
    datasetSha256: readMetaPin(
      'pii-workbench-dataset-sha256',
      typeof __PINNED_WORKBENCH_DATASET_SHA256__ !== 'undefined'
        ? __PINNED_WORKBENCH_DATASET_SHA256__
        : '',
    ),
    latestSha256: readMetaPin(
      'pii-latest-bundle-sha256',
      typeof __PINNED_LATEST_SHA256__ !== 'undefined' ? __PINNED_LATEST_SHA256__ : '',
    ),
  };

  let dataset: WorkbenchDataset | null = null;
  let integrityError: string | null = null;

  try {
    const dsRes = await fetchFn('./data/workbench-dataset.v1.json');
    if (!dsRes.ok) {
      throw new Error(`HTTP ${dsRes.status} loading workbench dataset`);
    }
    const dsBytes = new Uint8Array(await dsRes.arrayBuffer());
    const actualDsSha = await sha256HexBytes(dsBytes, subtle);
    if (!pins.datasetSha256 && !opts?.allowUnpinnedForTest) {
      throw new Error('Missing pinned workbench-dataset.v1.json SHA-256');
    }
    if (pins.datasetSha256 && actualDsSha !== pins.datasetSha256) {
      throw new Error('workbench-dataset.v1.json SHA-256 mismatch');
    }
    dataset = JSON.parse(new TextDecoder().decode(dsBytes)) as WorkbenchDataset;

    const latestRes = await fetchFn('./bundles/latest.json');
    if (!latestRes.ok) {
      throw new Error(`HTTP ${latestRes.status} loading bundles/latest.json`);
    }
    const latestBytes = new Uint8Array(await latestRes.arrayBuffer());
    const actualLatestSha = await sha256HexBytes(latestBytes, subtle);
    if (!pins.latestSha256 && !opts?.allowUnpinnedForTest) {
      throw new Error('Missing pinned bundles/latest.json SHA-256');
    }
    if (pins.latestSha256 && actualLatestSha !== pins.latestSha256) {
      throw new Error('bundles/latest.json SHA-256 mismatch');
    }
    const latestDoc = JSON.parse(new TextDecoder().decode(latestBytes)) as {
      manifest_sha256: string;
    };
    const mRes = await fetchFn(
      `./bundles/${latestDoc.manifest_sha256}/manifest.json`,
    );
    if (!mRes.ok) {
      throw new Error(`HTTP ${mRes.status} loading bundle manifest`);
    }
    const mBytes = new Uint8Array(await mRes.arrayBuffer());
    const actualMSha = await sha256HexBytes(mBytes, subtle);
    if (actualMSha !== latestDoc.manifest_sha256) {
      throw new Error('Bundle manifest SHA-256 mismatch');
    }
  } catch (err) {
    integrityError = err instanceof Error ? err.message : String(err);
  }

  let live: LiveSandboxState = {
    connected: false,
    sessionPresent: false,
    generation: 1,
    auditEntryCount: 0,
  };
  if (opts?.probeLiveApi !== false && !integrityError) {
    try {
      const stRes = await fetchFn(`${API_BASE}/state`, {
        method: 'GET',
        headers: { Accept: 'application/json' },
      });
      if (stRes.ok) {
        const stJson = (await stRes.json()) as Record<string, unknown>;
        if (stJson.live_sandbox === true) {
          live = {
            connected: true,
            sessionPresent: Boolean(stJson.session_present),
            generation: Number(stJson.generation ?? 1),
            auditEntryCount: Number(stJson.audit_entry_count ?? 0),
          };
        }
      }
    } catch {
      live = {
        connected: false,
        sessionPresent: false,
        generation: 1,
        auditEntryCount: 0,
      };
    }
  }

  return { dataset, live, integrityError };
}

export async function postJsonApi(
  path: string,
  body: Record<string, unknown>,
): Promise<{ status: number; data: Record<string, unknown> }> {
  const res = await fetch(`${API_BASE}${path}`, {
    method: 'POST',
    credentials: 'same-origin',
    headers: {
      'Content-Type': 'application/json',
      Origin: window.location.origin,
    },
    body: JSON.stringify(body),
  });
  const data = (await res.json()) as Record<string, unknown>;
  return { status: res.status, data };
}
