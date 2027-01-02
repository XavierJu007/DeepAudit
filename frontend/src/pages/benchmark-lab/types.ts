import type { OfflineBenchmarkRun } from "@/shared/api/observabilityLab";

export interface V31FrontierMetric {
  passed?: boolean;
  status?: string;
  recall?: number;
  precision?: number;
  fp_rate?: number;
  neg_control_fp_rate?: number;
  speedup?: number;
  speedup_ratio?: number;
  hit_ratio?: number;
  elapsed_ms?: number;
  cases_passed?: number;
  cases_total?: number;
  sat_proven?: number;
  unsat_proven?: number;
  detail?: string;
}

export interface V31FrontierChecks {
  field_sensitive_taint?: {
    passed?: boolean;
    positive_hit?: boolean;
    sibling_negative_control_clean?: boolean;
  };
  virtual_dispatch_di?: {
    passed?: boolean;
    hits?: number;
    total?: number;
    recall?: number;
  };
  closure_async_taint?: {
    passed?: boolean;
    hits?: number;
    total?: number;
    recall?: number;
  };
  symbolic_prover?: {
    passed?: boolean;
    compound_bypass_status?: string;
    compound_bypass_solver?: string;
    compound_bypass_witness_found?: boolean;
    anchored_allowlist_status?: string;
    anchored_allowlist_solver?: string;
    unsat_core_size?: number;
    accuracy?: number;
  };
  redos_prover?: {
    passed?: boolean;
    verified?: boolean;
    catastrophic?: boolean;
    growth_ratio?: number;
    timed_out_at?: number | null;
    lengths?: number[];
    timings_ms?: number[];
  };
  incremental_index?: {
    passed?: boolean;
    total_files?: number;
    reused_files?: number;
    reparsed_files?: number;
    cold_elapsed_ms?: number;
    warm_elapsed_ms?: number;
    hit_ratio?: number;
    speedup?: number;
  };
}

export interface V31FrontierSuite {
  version?: string;
  passed?: boolean;
  checks?: V31FrontierChecks;
  metrics?: Record<string, unknown>;
  field_sensitive_taint?: V31FrontierMetric;
  virtual_dispatch_di?: V31FrontierMetric;
  closure_taint?: V31FrontierMetric;
  z3_compound_proof?: V31FrontierMetric;
  redos_timing_prover?: V31FrontierMetric;
  incremental_index_speedup?: V31FrontierMetric;
}

export type V31FrontierMetricKey = keyof Pick<
  V31FrontierSuite,
  | "field_sensitive_taint"
  | "virtual_dispatch_di"
  | "closure_taint"
  | "z3_compound_proof"
  | "redos_timing_prover"
  | "incremental_index_speedup"
>;

export interface BenchmarkRunWithV31 extends OfflineBenchmarkRun {
  v31_frontier?: V31FrontierSuite | null;
}
