export type ScreenKey = 'overview' | 'inspector' | 'audit-log' | 'method';

export interface CiPair {
  point: number;
  ci95_wilson?: [number, number];
  ci95_cluster_bootstrap?: [number, number];
}

export interface Prf1Block {
  tp: number;
  fp: number;
  fn: number;
  precision: { point: number; ci95_cluster_bootstrap: [number, number] };
  recall: { point: number; ci95_cluster_bootstrap: [number, number] };
  f1: { point: number; ci95_cluster_bootstrap: [number, number] };
}

export interface BenchmarkReport {
  schema: string;
  method: string;
  split: string;
  corpus_manifest_sha256: string;
  bootstrap_resamples: number;
  denominator: number;
  outbound_leak_count: number;
  outbound_leak_blocked_documents: number;
  zero_leak_documents: number;
  outbound_leak_rate: { point: number; ci95_wilson: [number, number] };
  zero_leak_rate: { point: number; ci95_wilson: [number, number] };
  input_roundtrip_exact_count: number;
  input_roundtrip_rate: { point: number; ci95_wilson: [number, number] };
  rules_restoration_exact_count: number;
  fault_injection_controls: { total: number; caught: number; catch_rate: number };
  micro: Prf1Block;
  by_class: Record<string, Prf1Block>;
  by_stratum: Record<
    string,
    {
      label: string;
      documents: number;
      outbound_leaks: number;
      tp: number;
      fp: number;
      fn: number;
      precision: number;
      recall: number;
      f1: number;
    }
  >;
  deterministic_core_sha256: string;
  latency_ms: { p50: number; p95: number; p99: number; note: string };
  recall_in_distribution_rule_of_three_95_lower?: {
    span_level: number;
    document_level: number;
  };
}

export interface OodCategorySummary {
  items: number;
  fully_masked: number;
  gate_blocked: number;
  leaked: number;
  targets: number;
  targets_masked: number;
}

export interface OodEvalReport {
  schema: string;
  report_sha256: string;
  ood: {
    items_total: number;
    targets_total: number;
    targets_masked: number;
    target_recall: { point: number; ci95_wilson: [number, number] };
    fully_masked_items: number;
    fully_masked_rate: { point: number; ci95_wilson: [number, number] };
    unmasked_items: number;
    gate_caught_among_unmasked: number;
    gate_blocked_items_total: number;
    leaked_items: number;
    leaked_targets: number;
    boundary_leak_rate: { point: number; ci95_wilson: [number, number] };
    roundtrip_exact_items: number;
    pattern_narrowing_mutations: {
      trials: number;
      caught_by_independent_gate: number;
      catch_rate: number;
    };
    by_category: Record<string, OodCategorySummary>;
  };
  clean_negatives: {
    in_sample_author_written?: boolean;
    items_total: number;
    overmasked_items: number;
    overmask_rate: { point: number; ci95_wilson: [number, number] };
    false_blocked_items: number;
    false_block_rate: { point: number; ci95_wilson: [number, number] };
    synthetic_invoice_stress: {
      in_sample_templates?: boolean;
      trials_per_width: number;
      total_trials?: number;
      invoice_overmasked_total?: number;
      invoice_9digit_false_blocks: number;
      invoice_9digit_false_block_rate: number;
      invoice_10digit_false_blocks: number;
      invoice_10digit_false_block_rate: number;
    };
    untuned_homonym_probes?: {
      items_total: number;
      overmasked_items: number;
      overmask_rate: { point: number; ci95_wilson: [number, number] };
      false_blocked_items: number;
      false_block_rate: { point: number; ci95_wilson: [number, number] };
      affected_items: number;
      affected_rate: { point: number; ci95_wilson: [number, number] };
      random_digit_trials: {
        trials_per_width: number;
        total_trials: number;
        homonym_9digit_false_blocks: number;
        homonym_9digit_false_block_rate: number;
        homonym_10digit_false_blocks: number;
        homonym_10digit_false_block_rate: number;
        homonym_overmasked_total: number;
      };
    };
  };
}

export interface EntityClassMeta {
  code: string;
  token: string;
  domain: 'identity' | 'policy' | 'clinical';
  label: string;
  scope: string;
  detector: string;
  validator: string;
}

export interface StratumSpec {
  key: string;
  label: string;
  hard_case: string;
  held_out: number;
  dev: number;
  presets: number;
}

export interface PresetWalkthroughItem {
  preset_id: string;
  stratum: string;
  stratum_label: string;
  title: string;
  raw_text: string;
  raw_sha256: string;
  masked_text: string;
  masked_sha256: string;
  outbound_masked_note: string;
  restored_note: string;
  restored_sha256: string;
  unique_entities: number;
  total_spans: number;
  resolved_tokens: number;
  class_counts: Record<string, number>;
  raw_surfaces: string[];
}

export interface AuditEntryInput {
  seq: number;
  ts_ms: number;
  run_seq: number | null;
  event_kind: string;
  actor_role: string;
  counts_json: string;
  payload_sha256: string;
  prev_hash: string;
  entry_hash: string;
  summary?: string;
}

export interface SampleVaultToken {
  token: string;
  entity_class: string;
  offsets: string[];
  spans_count: number;
  span_hmac: string;
  surface_text: string;
}

export interface WorkbenchDataset {
  schema: string;
  corpus_manifest: {
    seed_name: string;
    public_seed: number;
    manifest_sha256: string;
    counts: { development: number; held_out: number; presets: number; benchmark_total: number };
  };
  bundle: {
    bundle_sha256: string;
    schema: string;
    recorded: boolean;
    label: string;
  };
  benchmark: BenchmarkReport;
  ood_eval?: OodEvalReport;
  entity_classes: EntityClassMeta[];
  strata: StratumSpec[];
  presets: PresetWalkthroughItem[];
  sample_audit: {
    preset_id: string;
    vault_tokens: SampleVaultToken[];
    audit_entries: AuditEntryInput[];
    leak_receipt: Record<string, unknown>;
  };
}

export interface LiveSandboxState {
  connected: boolean;
  probing?: boolean;
  sessionPresent: boolean;
  generation: number;
  auditEntryCount: number;
}

declare global {
  const __PINNED_LATEST_SHA256__: string;
  const __PINNED_WORKBENCH_DATASET_SHA256__: string;
}
