import type { Finding, FindingDetail, Program } from "../api/client";

export const program: Program = {
  id: 1,
  name: "Acme",
  platform: "hackerone",
  program_url: "https://hackerone.com/acme",
  policy_notes: null,
  max_requests_per_second: 2,
  allowed_methods: ["GET", "HEAD", "OPTIONS"],
  extra_headers: {},
  platform_handle: "acme",
  description: null,
  archived: false,
  is_active: true,
  created_at: "2026-12-01T00:00:00Z",
};

export const finding: Finding = {
  id: 7,
  program_id: 1,
  scan_id: null,
  title: "Reflected XSS in search",
  category: "xss",
  severity: "medium",
  status: "potential",
  confidence: 0.6,
  affected_url: "https://app.acme.test/search",
  description: "q is reflected",
  impact: "session theft",
  steps_to_reproduce: "1. open",
  remediation: null,
  references: null,
  fp_reasoning: null,
  cwe: "CWE-79",
  source: "safe_check",
  check_id: "reflection",
  duplicate_of_id: null,
  details: {},
  evidence_count: 0,
  scope_status: "in_scope",
  scope_reason: "matches an in-scope rule",
  reviewed_at: null,
  created_at: "2026-12-01T00:00:00Z",
  updated_at: "2026-12-01T00:00:00Z",
};

export const detail: FindingDetail = { ...finding, evidence: [], similar: [] };
