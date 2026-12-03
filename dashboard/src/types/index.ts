// ─── Network ─────────────────────────────────────────────────────────────────
export interface Account { username: string; type: string; privilege_level: number; }
export interface Vector {
  vector_id: string; technique: string; technique_name?: string;
  cve: string | null;
  /** Null when the step has no scored vector (e.g. a lateral move on a reused credential). */
  cvss: number | null;
  features: Record<string, unknown>; verified_exploitable: boolean | null;
}
export interface Host {
  hostname: string; role: string; os: string; kernel_version: string;
  asset_value: number; is_entry_point: boolean; is_crown_jewel: boolean;
  accounts: Account[]; vectors: Vector[];
}
export interface ReachabilityEdge { from_host: string; to_host: string; port: number; service: string; }
export interface NetworkData { hosts: Host[]; reachability: ReachabilityEdge[]; }

// ─── Paths ────────────────────────────────────────────────────────────────────
export interface Credential { cred_id: string; type: string; discoverable_at: string; }
export interface PathStep {
  step_number: number; source_host: string; target_host: string;
  source_account: Account; target_account: Account;
  vector: Vector; credential: Credential | null;
  description: string; verified: boolean | null;
}
export interface AttackPath {
  path_id: string; name: string; length: number;
  entry_host: string; crown_jewel_host: string;
  overall_verified: boolean | null;
  steps: PathStep[];
}
export interface PathsResponse {
  scenario: string; name: string; entry_point: string; crown_jewel: string;
  total_paths: number; paths: AttackPath[]; description: string;
  applied_fixes?: string[]; eliminated_path_ids?: string[];
  config_covered?: number;
  /** From the last verify run; null until one has happened. */
  execution_verified?: number | null; execution_partial?: number | null;
  algorithm?: string; facts_source?: string; facts_collected_at?: string | null;
  negative_controls?: NegativeControl[];
}

// ─── Verify ───────────────────────────────────────────────────────────────────
export interface VerifyEvidence {
  technique: string; exit_code: number; stdout: string; telemetry: string;
  /** The command the verifier ran, one statement per line; empty if nothing ran. */
  command?: string[];
  /** The account and host it ran as. */
  run_as?: string | null; host?: string;
  /** True when Docker was unreachable and the result is simulated, not executed. */
  simulated?: boolean;
}
export interface VerifyStep {
  step_number: number;
  verified: boolean;
  /** Three-valued status: "escalated" | "not_escalated" | "not_executable" */
  status?: string;
  /** Reason text from the API (only meaningful for not_executable steps). */
  reason?: string;
  evidence: VerifyEvidence;
}
export interface VerifyPathResult {
  overall_verified: boolean;
  /** Three-valued path status: "verified" | "partial" | "failed" */
  status?: string;
  failed_at_step?: number;
  steps_verified?: number;
  steps_total?: number;
  not_executable?: Array<{ step_number: number; technique: string; reason: string }>;
  steps: VerifyStep[];
}
export interface VerifyData {
  execution_run_id: string; status: string; timestamp: string;
  simulated?: boolean;
  summary: { paths_tested: number; paths_verified: number; paths_failed: number; paths_partial?: number; precision?: number; };
  results: Record<string, VerifyPathResult>;
}

// ─── Remediation ──────────────────────────────────────────────────────────────
export interface Fix {
  fix_id: string; rank: number; title: string; chokepoint_type: string;
  target_host: string; target_vector: string; technique_broken: string;
  cost: number; description: string; paths_eliminated: string[];
  efficacy_percentage: number; is_recommended_chokepoint: boolean;
}
export interface EfficacyPoint { fixes_applied: number; paths_remaining: number; paths_eliminated: number; reduction_pct: number; }
export interface RemediationData {
  // NOTE: the service returns the ENUMERATED path count in total_verified_paths;
  // the name is legacy. Prefer total_enumerated_paths when present.
  total_verified_paths: number;
  total_enumerated_paths?: number;
  _verification_note?: string;
  ranked_fixes: Fix[];
  efficacy_curve: EfficacyPoint[];
  /** Smallest set of fixes that together break every path (the chokepoints). */
  minimum_cover?: { fixes: string[]; size: number; cost: number; covers_all_paths: boolean };
  /** Real list of applied fix ids, read from GET /api/remediation on load. */
  applied_fixes?: string[];
  ordering_comparison?: {
    greedy_fixes_to_full_cover: number | null;
    naive_fixes_to_full_cover: number | null;
    greedy_cost_to_full_cover: number | null;
    naive_cost_to_full_cover: number | null;
    greedy_reaches_cover_no_later: boolean;
    greedy_cost_no_higher: boolean;
  };
}

// ─── Knowledge (techniques & CVEs) ─────────────────────────────────────────────
export interface KnowledgeTechnique {
  attack_id: string; name: string; tactic: string; description: string;
  cwe: string[]; capec: string[]; present_in_lab: boolean;
}
export interface KnowledgeCVE {
  cve_id: string; name: string; base_cvss: number | null; cvss_vector: string;
  attack_id: string; affected: string; description: string; present_in_lab: boolean;
}
export interface KnowledgeData {
  source: string; techniques: KnowledgeTechnique[]; cves: KnowledgeCVE[];
  demonstrated_count: number;
}

// ─── Status ───────────────────────────────────────────────────────────────────
export interface StatusMetrics {
  hosts_count: number; vectors_count: number; enumerated_paths: number;
  verified_paths: number; config_coverage?: string; execution_precision?: number | null;
  precision?: string; partial_paths?: number;
  chokepoints_identified: number;
  active_scenario: string; applied_fixes_count?: number; eliminated_paths_count?: number;
}
export interface StatusData {
  system: string; version: string; status: string; lab_environment: string;
  summary_metrics: StatusMetrics;
}

// ─── Benign Negative Controls ─────────────────────────────────────────────────
export interface NegativeControl {
  host: string;
  technique: string;
  path?: string;
  rule?: string;
  cve?: string;
  reason: string;
}
export interface BenignData {
  scenario: string;
  hosts_probed: string[];
  enumerated_paths: number;
  false_alarms: number;
  conditions_examined_and_cleared: number;
  negative_controls: NegativeControl[];
  summary: string;
}

// ─── ML Exploitability Scorer ─────────────────────────────────────────────────
export interface PathScore {
  path_id: string;
  joint_probability: number;
  contains_unverified_step: boolean;
  steps: Array<{
    step_number: number;
    technique: string;
    host: string;
    probability: number;
    confidence: string;
    basis: string;
  }>;
}
export interface ScorerMetricRow {
  name: string;
  kind: string;
  feature_tier: string;
  n_test: number;
  accuracy: number;
  precision: number;
  recall: number;
  macro_f1: number;
  roc_auc: number | null;
  brier_score: number;
}
export interface ScorerData {
  model: {
    trained: boolean;
    status: string;
    model_type: string;
    label_source: string;
    records_total: number;
    records_trainable: number;
    records_positives: number;
    records_negatives: number;
    records_excluded_not_executable: number;
    records_flagged_param_mismatch: number;
    positive_rate: number | null;
    split_strategy: string;
    test_metrics: ScorerMetricRow | null;
    baselines: ScorerMetricRow[];
    ablations: ScorerMetricRow[];
    beats_cvss_baseline: boolean | null;
    beats_majority_baseline: boolean | null;
    caveats: string[];
  };
  path_scores: Record<string, PathScore>;
  real_cve_benchmark?: {
    dataset: { total_cves: number; test_2024: { n: number; positives: number; pos_rate: number } };
    test_2024_results: Array<{
      name: string; kind: string; roc_auc: number; pr_auc: number;
      macro_f1: number; recall_at_100: number; brier_score: number; ece: number;
    }>;
  } | null;
}
