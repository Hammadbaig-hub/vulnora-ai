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
  is_active: boolean;
  created_at: string;
}

export interface ProgramUpdate {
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
  audit: (limit = 50, opts: { important?: boolean; decision?: string } = {}) => {
    const q = new URLSearchParams({ limit: String(limit) });
    if (opts.important) q.set("important", "true");
    if (opts.decision) q.set("decision", opts.decision);
    return request<AuditEntry[]>(`/api/audit?${q}`);
  },
  listPrograms: () => request<Program[]>("/api/programs"),
  createProgram: (data: ProgramCreate) =>
    request<Program>("/api/programs", { method: "POST", body: JSON.stringify(data) }),
  deleteProgram: (id: number) => request<void>(`/api/programs/${id}`, { method: "DELETE" }),
  updateProgram: (id: number, data: ProgramUpdate) =>
    request<Program>(`/api/programs/${id}`, { method: "PATCH", body: JSON.stringify(data) }),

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
  listScans: (programId?: number, limit = 20) =>
    request<Scan[]>(`/api/scans?limit=${limit}${programId ? `&program_id=${programId}` : ""}`),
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

  checkTarget: (programId: number, target: string, method: string) =>
    request<ScopeDecision>(`/api/programs/${programId}/scope/check`, {
      method: "POST",
      body: JSON.stringify({ target, method }),
    }),
};
