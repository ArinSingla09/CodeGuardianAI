export type Severity = "critical" | "major" | "minor" | "info";
export type Category = "vulnerability" | "bug" | "code_smell" | "error";
export type Decision = "APPROVE" | "APPROVE_WITH_WARNINGS" | "BLOCK" | "APPROVE_OVERRIDE";

export interface Finding {
  id: string;
  category: Category;
  severity: Severity;
  title: string;
  file_path: string;
  start_line: number;
  end_line: number;
  evidence: string;
  explanation: string;
  rule_id?: string;
  cwe?: string | null;
  owasp?: string | null;
  suggested_fix: string;
  confidence?: number;
  validated?: boolean;
  tool?: string;
  fingerprint: string;
  status?: "new" | "existing" | "fixed" | "suppressed";
  in_diff?: boolean;
  citations?: (string | { title?: string; source?: string; url?: string; id?: string })[];
  validation_note?: string;
  suppressed_by?: { decision?: string; user?: string; reason?: string; at?: string } | null;
}

export interface Report {
  report_version: string;
  executive_summary: {
    repository: string;
    branch_or_ref: string;
    commit?: string | null;
    mode: string;
    pr_number?: number | null;
    scan_id: string;
    scan_date: string;
    tools: Record<string, { available: boolean; count: number }>;
    model: { chat_deployment?: string | null; prompt_version: string; llm_enabled: boolean };
    overall_risk: string;
    counts_by_severity: Partial<Record<Severity, number>>;
    counts_by_category: Partial<Record<Category, number>>;
    total_findings: number;
    gate_result?: Decision | null;
    narrative: string;
  };
  scope_and_method: {
    files_scanned: string[];
    files_skipped: (string | { file?: string; reason?: string })[];
    tools_used: string[];
    tools_unavailable: string[];
    knowledge_sources: string[];
    limits: Record<string, number>;
    tokens: { prompt_tokens: number; completion_tokens: number; total_tokens: number; llm_calls: number };
    candidates: number;
    rejected_by_validator: number;
  };
  findings_overview: {
    matrix: Record<string, Record<string, number>>;
    top_risky_files: { file: string; risk_score: number }[];
    change_since_last_scan: { new: number; existing: number; fixed: number };
    fixed_findings: unknown[];
    first_scan: boolean;
  };
  findings: Finding[];
  suppressed_findings: Finding[];
  dependency_and_secret_scan: {
    vulnerable_packages: { id: string; title: string; fix: string }[];
    secrets: { id: string; file_path: string; line: number; evidence_masked: string }[];
  };
  code_quality: { code_smells: number; by_rule: Record<string, number> };
  recommendations: { fix_first: string[]; fix_next: string[]; backlog: string[] };
  validation_record: {
    status: string;
    defects: { check?: string; message?: string; type?: string; detail?: string; finding_id?: string; severity?: string }[];
    checks_performed: string[];
    validator: string;
    attempts: number;
  };
  appendix: { removed_during_validation: unknown[]; limitations: string[]; configuration?: Record<string, unknown>; raw_json_export?: string };
}

export interface TrailStep { node: string; at: number }

export interface Run {
  id: string;
  status: "queued" | "running" | "completed" | "failed" | "awaiting_review" | "overridden" | "blocked";
  mode?: "full" | "pr";
  repository?: string;
  step?: string;
  trail?: TrailStep[];
  decision?: Decision | null;
  decision_detail?: { decision: Decision; reasons?: string[]; check_conclusion?: string; review_event?: string } | null;
  created_at?: string;
  updated_at?: string;
  duration_seconds?: number;
  validated_count?: number;
  candidate_count?: number;
  rejected_count?: number;
  suppressed_count?: number;
  severity_counts?: Partial<Record<Severity, number>>;
  report_attempts?: number | null;
  report_url?: string | null;
  tool_calls?: number;
  tokens?: { total_tokens?: number; llm_calls?: number };
  changes?: { new?: number | null; existing?: number | null; fixed?: number | null };
  errors?: string[];
  request?: { repo?: string; pr_number?: number };
  pr_number?: number | null;
  report_token?: string | null;
  simulation?: { scenario: string; expected: Decision; title: string; changed_files: string[] };
  override?: { user?: string; reason?: string; decision?: string };
}

export interface ServiceStatus {
  id: string;
  name: string;
  kind: "api" | "agent" | "mcp";
  protocol: string;
  transport: "http" | "in-process";
  url?: string | null;
  status: "up" | "down";
  latency_ms: number | null;
  detail: string;
  card?: { name: string; description: string; version: string; protocolVersion: string; skills: { id: string; description: string }[] } | null;
}

export interface SystemStatus {
  service: string;
  version: string;
  time: string;
  topology: "single-process" | "distributed";
  services: ServiceStatus[];
  integrations: { id: string; name: string; configured: boolean; detail: string }[];
  analysers: { name: string; available: boolean }[];
  config: Record<string, string | number | boolean>;
  pr_simulation: { available: boolean; reason: string };
}

export interface Scenario { name: string; title: string; expected: Decision; files: Record<string, string> }

export interface GithubCall {
  tool: string;
  at: string;
  conclusion?: string;
  title?: string;
  summary?: string;
  annotations?: { path: string; start_line: number; end_line: number; annotation_level: string; title: string; message: string }[];
  event?: string;
  body?: string;
  name?: string;
  status?: string;
}

export interface OfflinePr {
  scenario: string;
  title: string;
  expected: Decision;
  actual: Decision;
  correct: boolean;
  check_conclusion: string;
  review_event: string;
  annotations: number;
  findings: number;
  duration_s: number;
  changed_files: string[];
  trail?: string[];
  files?: Record<string, string>;
  check_title?: string;
  annotations_detail: NonNullable<GithubCall["annotations"]>;
  review_body: string;
  reasons: string[];
}

export interface Snapshot {
  generated_at: string;
  evaluation: {
    sheet: Record<string, string>[];
    score: {
      findings: number; true_findings: number; false_positives: number; seeded: number; found: number;
      recall: number; vuln_recall: number; precision: number; fp_rate: number; f1: number; severity_accuracy: number;
      missed: string[]; [k: string]: unknown;
    } | null;
    ground_truth: Record<string, string>[];
  };
  retrieval: Record<string, string>[];
  pr_offline: OfflinePr[];
  pr_live: Record<string, string>[];
  sample_report: Report | null;
}
