// Typed wrapper around the FastAPI backend (/api/* is proxied by Vite).

export type Platform = "hackerone" | "bugcrowd" | "custom";

export interface Health {
  status: string;
  app: string;
  version: string;
  environment: string;
  database: string;
  ai_provider: string;
}

export interface Stats {
  programs: number;
  total_assets: number;
  in_scope_assets: number;
  out_of_scope_assets: number;
  live_assets: number;
  endpoints_total: number;
  out_of_scope_blocked: number;
  findings_total: number;
  findings_confirmed: number;
  findings_potential: number;
  findings_false_positive: number;
  scans_total: number;
  reports_total: number;
}

export interface Program {
  id: number;
  name: string;
  platform: Platform;
  program_url: string | null;
  policy_notes: string | null;
  max_requests_per_second: number;
  allowed_methods: string[];
  extra_headers: Record<string, string>;
  platform_handle: string | null;
  is_active: boolean;
  created_at: string;
}

export interface ProgramUpdate {
  name?: string;
  platform?: Platform;
  program_url?: string | null;
  platform_handle?: string | null;
  policy_notes?: string | null;
  max_requests_per_second?: number;
  allowed_methods?: string[];
  extra_headers?: Record<string, string>;
  is_active?: boolean;
}

export type RuleType = "in_scope" | "out_of_scope";
export type TargetType = "domain" | "wildcard" | "url" | "path" | "ip" | "cidr";
export type ImportFormat = "auto" | "text" | "hackerone_csv" | "hackerone_json" | "json";

export interface ScopeRule {
  id: number;
  program_id: number;
  rule_type: RuleType;
  target_type: TargetType;
  value: string;
  notes: string | null;
  created_at: string;
}

export interface ScopeImportResult {
  format: string;
  added: ScopeRule[];
  skipped_existing: number;
  warnings: string[];
  assets_reclassified: number;
}

export interface ScopeDecision {
  allowed: boolean;
  reason: string;
  target: string;
  matched_rule: string | null;
  host: string | null;
}

export interface ScopeStatus {
  emergency_stop: boolean;
  global_max_requests_per_second: number;
  forbidden_methods: string[];
}

export interface ProgramCreate {
  name: string;
  platform: Platform;
  program_url?: string;
  policy_notes?: string;
  max_requests_per_second?: number;
  platform_handle?: string;
}

export interface ProgramSummary {
  program_id: number;
  scope_rules: number;
  in_scope_rules: number;
  assets: number;
  in_scope_assets: number;
  live_assets: number;
  endpoints: number;
  scans: number;
  findings: number;
  findings_open: number;
  reports: number;
  last_scan_at: string | null;
}

export interface AuditEntry {
  id: number;
  timestamp: string;
  actor: string;
  action: string;
  target: string | null;
  decision: "allowed" | "blocked" | "info";
  program_id: number | null;
  details: Record<string, unknown>;
}

export interface ReconOptions {
  passive: boolean;
  active: boolean;
  common_paths: boolean;
  use_subfinder: boolean;
  max_hosts: number;
  max_requests: number;
  workers: number;
}

export interface ScanStats {
  stage?: string;
  // safe checks
  targets_total?: number;
  targets_done?: number;
  findings_new?: number;
  findings_updated?: number;
  skipped_out_of_scope?: number;
  checks?: string[];
  // recon
  hosts_found?: number;
  in_scope_hosts?: number;
  out_of_scope_hosts?: number;
  urls_found?: number;
  hosts_total?: number;
  hosts_probed?: number;
  live_hosts?: number;
  requests?: number;
  errors?: string[];
}

export interface Scan {
  id: number;
  program_id: number;
  scan_type: string;
  status: "pending" | "running" | "completed" | "failed" | "stopped";
  started_at: string | null;
  finished_at: string | null;
  summary: string | null;
  options: Partial<ReconOptions>;
  stats: ScanStats;
  created_at: string;
}

export interface Asset {
  id: number;
  host: string;
  url: string | null;
  asset_type: string;
  source: string;
  in_scope: boolean;
  scope_reason: string | null;
  is_live: boolean | null;
  http_status: number | null;
  title: string | null;
  web_server: string | null;
  technologies: string[];
  last_checked_at: string | null;
  discovered_at: string;
}

export interface EndpointItem {
  id: number;
  url: string;
  host: string;
  path: string;
  category: string;
  source: string;
  status_code: number | null;
  content_type: string | null;
  in_scope: boolean;
  discovered_at: string;
}

export interface EndpointPage {
  total: number;
  items: EndpointItem[];
  categories: Record<string, number>;
}

export interface Integration {
  name: string;
  available: boolean;
  path: string | null;
  passive: boolean;
  description: string;
  install_hint: string;
}

export type AIProvider = "none" | "ollama" | "openai_compatible";

export interface AISettings {
  provider: AIProvider;
  base_url: string;
  model: string;
  api_key_set: boolean;
  api_key_hint: string | null;
  is_local: boolean;
}

export interface AITestResult {
  ok: boolean;
  message: string;
  models: string[];
  latency_ms: number;
}

export interface Hypothesis {
  category: string;
  title: string;
  target_url: string;
  rationale: string;
  safe_checks: string[];
  priority: "low" | "medium" | "high";
  confidence: number;
}

export interface AIAnalysis {
  id: number;
  program_id: number;
  kind: string;
  status: "pending" | "running" | "completed" | "failed";
  engine: string | null;
  summary: string | null;
  result: { summary?: string; hypotheses?: Hypothesis[] };
  notes: string[];
  input_stats: Record<string, number>;
  error: string | null;
  duration_ms: number | null;
  created_at: string;
  finished_at: string | null;
}

export type Severity = "info" | "low" | "medium" | "high" | "critical";
export type FindingStatus = "potential" | "confirmed" | "false_positive" | "duplicate" | "reported";
export type FindingSource = "manual" | "safe_check" | "ai_hypothesis";

export interface Finding {
  id: number;
  program_id: number;
  scan_id: number | null;
  title: string;
  category: string;
  severity: Severity;
  status: FindingStatus;
  confidence: number;
  affected_url: string | null;
  description: string | null;
  impact: string | null;
  steps_to_reproduce: string | null;
  remediation: string | null;
  fp_reasoning: string | null;
  cwe: string | null;
  source: FindingSource;
  check_id: string | null;
  duplicate_of_id: number | null;
  details: {
    review?: Review & { notes?: string[] };
    recheck?: { reproduced: boolean; at: string; requests: number };
    check?: { id: string; key: string; target: string };
  };
  evidence_count: number;
  reviewed_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface Evidence {
  id: number;
  finding_id: number;
  kind: "http" | "note" | "file";
  url: string;
  method: string;
  request_text: string | null;
  response_text: string | null;
  status_code: number | null;
  response_headers: Record<string, string>;
  summary: string | null;
  reproduction_steps: string | null;
  scope_check: string | null;
  sha256: string | null;
  file_name: string | null;
  content_type: string | null;
  file_size: number | null;
  redacted: boolean;
  captured_at: string;
}

export interface FindingDetail extends Finding {
  evidence: Evidence[];
  similar: number[];
}

export interface FindingPage {
  total: number;
  items: Finding[];
}

export interface FindingCreate {
  title: string;
  category: string;
  severity?: Severity;
  affected_url: string;
  description?: string;
  impact?: string;
  steps_to_reproduce?: string;
  remediation?: string;
  confidence?: number;
  source?: "manual" | "ai_hypothesis";
}

export type FindingUpdate = Partial<Omit<FindingCreate, "source">> & {
  status?: FindingStatus;
  fp_reasoning?: string | null;
  duplicate_of_id?: number | null;
};

export interface EvidenceCreate {
  kind: "http" | "note" | "file";
  summary?: string;
  url?: string;
  method?: string;
  request_text?: string;
  response_text?: string;
  status_code?: number;
  reproduction_steps?: string;
  text?: string;
  file_name?: string;
  content_type?: string;
  content_base64?: string;
}

export interface Review {
  verdict: "likely_valid" | "needs_more_evidence" | "likely_false_positive" | "informational";
  confidence: number;
  reasons: string[];
  duplicate_candidates: number[];
  engine: string;
}

export interface ReviewResult extends Review {
  notes: string[];
  finding: Finding;
}

export interface RecheckResult {
  reproduced: boolean;
  at: string;
  requests: number;
  finding: Finding;
}

export interface CheckInfo {
  id: string;
  name: string;
  description: string;
  max_requests_per_target: number;
}

export type ReportPlatform = "hackerone" | "bugcrowd" | "generic";
export type ReportStatus = "draft" | "ready" | "submitted";

export interface Report {
  id: number;
  finding_id: number;
  program_id: number | null;
  title: string;
  platform: ReportPlatform;
  status: ReportStatus;
  content_markdown: string;
  warnings: string[];
  created_at: string;
  updated_at: string | null;
}

export interface Dashboard {
  stats: Stats;
  findings_by_severity: Record<string, number>;
  findings_by_status: Record<string, number>;
  findings_by_category: Record<string, number>;
  reports_by_status: Record<string, number>;
  active_scans: number;
  emergency_stop: boolean;
  activity: { date: string; actions: number; requests: number; blocked: number }[];
  programs: {
    id: number;
    name: string;
    platform: Platform;
    is_active: boolean;
    in_scope_assets: number;
    findings: number;
    open_findings: number;
  }[];
  recent_findings: Finding[];
}

export interface AuditFilters {
  important?: boolean;
  decision?: string;
  action?: string;
  actor?: string;
  search?: string;
  program_id?: number;
  offset?: number;
}

function auditQuery(limit: number, opts: AuditFilters): URLSearchParams {
  const q = new URLSearchParams({ limit: String(limit) });
  if (opts.important) q.set("important", "true");
  if (opts.decision) q.set("decision", opts.decision);
  if (opts.action) q.set("action", opts.action);
  if (opts.actor) q.set("actor", opts.actor);
  if (opts.search) q.set("search", opts.search);
  if (opts.program_id) q.set("program_id", String(opts.program_id));
  if (opts.offset) q.set("offset", String(opts.offset));
  return q;
}

export class ApiError extends Error {
  constructor(
    public status: number,
    message: string,
  ) {
    super(message);
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  let res: Response;
  try {
    res = await fetch(path, {
      ...init,
      headers: { "Content-Type": "application/json", ...(init?.headers ?? {}) },
    });
  } catch {
    throw new ApiError(0, "Cannot reach the backend. Is it running on port 8000?");
  }
  if (!res.ok) {
    let message = `${res.status} ${res.statusText}`;
    try {
      const body = await res.json();
      if (typeof body.detail === "string") message = body.detail;
      else if (Array.isArray(body.detail)) message = body.detail.map((d: { msg: string }) => d.msg).join("; ");
    } catch {
      /* response had no JSON body */
    }
    throw new ApiError(res.status, message);
  }
  return (res.status === 204 ? undefined : await res.json()) as T;
}

export const api = {
  health: () => request<Health>("/api/health"),
  stats: () => request<Stats>("/api/stats"),
  dashboard: (days = 14) => request<Dashboard>(`/api/dashboard?days=${days}`),
  audit: (limit = 50, opts: AuditFilters = {}) => request<AuditEntry[]>(`/api/audit?${auditQuery(limit, opts)}`),
  auditExportUrl: (opts: AuditFilters = {}) => `/api/audit/export?${auditQuery(10000, opts)}`,
  listPrograms: () => request<Program[]>("/api/programs"),
  createProgram: (data: ProgramCreate) =>
    request<Program>("/api/programs", { method: "POST", body: JSON.stringify(data) }),
  deleteProgram: (id: number) => request<void>(`/api/programs/${id}`, { method: "DELETE" }),
  updateProgram: (id: number, data: ProgramUpdate) =>
    request<Program>(`/api/programs/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  programSummary: (id: number) => request<ProgramSummary>(`/api/programs/${id}/summary`),

  // Scope Manager
  scopeStatus: () => request<ScopeStatus>("/api/scope/status"),
  setEmergencyStop: (active: boolean, reason = "") =>
    request<ScopeStatus>("/api/scope/emergency-stop", { method: "POST", body: JSON.stringify({ active, reason }) }),
  listRules: (programId: number) => request<ScopeRule[]>(`/api/programs/${programId}/scope`),
  addRule: (programId: number, rule: { rule_type: RuleType; target_type: TargetType | "auto"; value: string; notes?: string }) =>
    request<ScopeRule>(`/api/programs/${programId}/scope/rules`, { method: "POST", body: JSON.stringify(rule) }),
  deleteRule: (programId: number, ruleId: number) =>
    request<void>(`/api/programs/${programId}/scope/rules/${ruleId}`, { method: "DELETE" }),
  importScope: (programId: number, content: string, format: ImportFormat, replace: boolean) =>
    request<ScopeImportResult>(`/api/programs/${programId}/scope/import`, {
      method: "POST",
      body: JSON.stringify({ content, format, replace }),
    }),
  // Recon
  startRecon: (programId: number, options: ReconOptions) =>
    request<Scan>(`/api/programs/${programId}/recon`, { method: "POST", body: JSON.stringify(options) }),
  listScans: (programId?: number, limit = 20, scanType?: "recon" | "safe_checks") =>
    request<Scan[]>(
      `/api/scans?limit=${limit}${programId ? `&program_id=${programId}` : ""}${scanType ? `&scan_type=${scanType}` : ""}`,
    ),
  stopScan: (scanId: number) => request<Scan>(`/api/scans/${scanId}/stop`, { method: "POST" }),
  listAssets: (programId: number) => request<Asset[]>(`/api/programs/${programId}/assets`),
  listEndpoints: (programId: number, params: { category?: string; search?: string; limit?: number }) => {
    const q = new URLSearchParams({ limit: String(params.limit ?? 200) });
    if (params.category) q.set("category", params.category);
    if (params.search) q.set("search", params.search);
    return request<EndpointPage>(`/api/programs/${programId}/endpoints?${q}`);
  },
  integrations: () => request<Integration[]>("/api/integrations"),

  // AI
  aiSettings: () => request<AISettings>("/api/ai/settings"),
  saveAISettings: (data: {
    provider: AIProvider;
    base_url: string;
    model: string;
    api_key?: string;
    clear_api_key?: boolean;
  }) => request<AISettings>("/api/ai/settings", { method: "PUT", body: JSON.stringify(data) }),
  testAI: () => request<AITestResult>("/api/ai/test", { method: "POST" }),
  startAnalysis: (programId: number) =>
    request<AIAnalysis>(`/api/programs/${programId}/ai/analyze`, { method: "POST" }),
  listAnalyses: (programId: number) => request<AIAnalysis[]>(`/api/programs/${programId}/ai/analyses`),

  // Controlled testing (safe checks)
  listChecks: () => request<CheckInfo[]>("/api/checks"),
  startChecks: (
    programId: number,
    body: { checks: string[]; max_requests: number; max_targets: number; confirm_authorized: boolean },
  ) => request<Scan>(`/api/programs/${programId}/checks`, { method: "POST", body: JSON.stringify(body) }),

  // Findings + evidence
  listFindings: (
    params: {
      program_id?: number;
      status?: string;
      severity?: string;
      category?: string;
      search?: string;
      limit?: number;
      offset?: number;
    } = {},
  ) => {
    const q = new URLSearchParams();
    Object.entries(params).forEach(([k, v]) => {
      if (v !== undefined && v !== "" && v !== null) q.set(k, String(v));
    });
    return request<FindingPage>(`/api/findings?${q}`);
  },
  getFinding: (id: number) => request<FindingDetail>(`/api/findings/${id}`),
  createFinding: (programId: number, data: FindingCreate) =>
    request<FindingDetail>(`/api/programs/${programId}/findings`, { method: "POST", body: JSON.stringify(data) }),
  updateFinding: (id: number, data: FindingUpdate) =>
    request<FindingDetail>(`/api/findings/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteFinding: (id: number) => request<void>(`/api/findings/${id}`, { method: "DELETE" }),
  addEvidence: (findingId: number, data: EvidenceCreate) =>
    request<Evidence>(`/api/findings/${findingId}/evidence`, { method: "POST", body: JSON.stringify(data) }),
  deleteEvidence: (id: number) => request<void>(`/api/evidence/${id}`, { method: "DELETE" }),
  verifyEvidence: (id: number) => request<{ evidence_id: number; intact: boolean }>(`/api/evidence/${id}/verify`),
  evidenceFileUrl: (id: number) => `/api/evidence/${id}/file`,
  reviewFinding: (id: number, useAi: boolean) =>
    request<ReviewResult>(`/api/findings/${id}/review`, { method: "POST", body: JSON.stringify({ use_ai: useAi }) }),
  recheckFinding: (id: number) => request<RecheckResult>(`/api/findings/${id}/recheck`, { method: "POST" }),

  // Reports
  generateReport: (findingId: number, platform?: ReportPlatform) =>
    request<Report>(`/api/findings/${findingId}/reports`, {
      method: "POST",
      body: JSON.stringify(platform ? { platform } : {}),
    }),
  listReports: (params: { program_id?: number; finding_id?: number } = {}) => {
    const q = new URLSearchParams();
    if (params.program_id) q.set("program_id", String(params.program_id));
    if (params.finding_id) q.set("finding_id", String(params.finding_id));
    return request<Report[]>(`/api/reports?${q}`);
  },
  getReport: (id: number) => request<Report>(`/api/reports/${id}`),
  updateReport: (id: number, data: { title?: string; content_markdown?: string; status?: ReportStatus }) =>
    request<Report>(`/api/reports/${id}`, { method: "PATCH", body: JSON.stringify(data) }),
  deleteReport: (id: number) => request<void>(`/api/reports/${id}`, { method: "DELETE" }),
  reportExportUrl: (id: number, format: "markdown" | "html") => `/api/reports/${id}/export?format=${format}`,

  checkTarget: (programId: number, target: string, method: string) =>
    request<ScopeDecision>(`/api/programs/${programId}/scope/check`, {
      method: "POST",
      body: JSON.stringify({ target, method }),
    }),
};
