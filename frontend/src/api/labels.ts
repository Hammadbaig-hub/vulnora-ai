// Human-readable names shared by several pages.

export const CATEGORY_NAMES: Record<string, string> = {
  sqli: "SQL Injection",
  xss: "Cross-Site Scripting",
  idor: "IDOR",
  broken_access_control: "Broken Access Control",
  authentication: "Authentication",
  authorization: "Authorization",
  ssrf: "SSRF",
  csrf: "CSRF",
  open_redirect: "Open Redirect",
  security_misconfiguration: "Security Misconfiguration",
  information_disclosure: "Information Disclosure",
  api_security: "API Security",
  business_logic: "Business Logic",
  file_upload: "File Upload",
  session_management: "Session Management",
  cors_misconfiguration: "CORS Misconfiguration",
  server_side: "Server-side",
  bola: "BOLA",
  bfla: "BFLA",
  privilege_escalation: "Privilege Escalation",
  command_injection: "Command Injection",
  ssti: "Template Injection (SSTI)",
  ldap_injection: "LDAP Injection",
  xml_injection: "XML Injection / XXE",
  rce: "Remote Code Execution",
  path_traversal: "Path Traversal",
  password_recovery: "Password Recovery",
  sensitive_data_exposure: "Sensitive Data Exposure",
  excessive_data_exposure: "Excessive Data Exposure",
  api_authentication: "API Authentication",
  api_authorization: "API Authorization",
  api_configuration: "API Configuration",
};

export const CLASSIFICATIONS = [
  "verified_local_lab",
  "needs_review",
  "potential",
  "hypothesis",
  "informational",
  "false_positive",
] as const;

export const CLASSIFICATION_LABELS: Record<string, string> = {
  verified_local_lab: "Verified in Local Lab",
  needs_review: "Needs Review",
  potential: "Potential",
  hypothesis: "Hypothesis",
  informational: "Informational",
  false_positive: "False Positive",
};

export const CLASSIFICATION_HELP: Record<string, string> = {
  verified_local_lab: "Reproduced by an automated verifier against the synthetic local lab only.",
  needs_review: "Evidence directly shows the behaviour, or evidence conflicts. A human must reproduce it.",
  potential: "An indicator was observed in real evidence. Not verified.",
  hypothesis: "Based only on URL / parameter patterns. A test idea, not a finding.",
  informational: "Real observation without security impact on its own (or excluded by program policy).",
  false_positive: "Filtered: the evidence contradicts it or only shows a generic error.",
};

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const FINDING_STATUSES = [
  "new",
  "needs_review",
  "potential",
  "confirmed",
  "false_positive",
  "duplicate",
  "submitted",
  "resolved",
] as const;

export const STATUS_LABELS: Record<string, string> = {
  new: "New",
  needs_review: "Needs review",
  potential: "Potential",
  confirmed: "Confirmed (human)",
  false_positive: "False positive",
  duplicate: "Duplicate",
  submitted: "Submitted",
  resolved: "Resolved",
  draft: "Draft",
  approved: "Approved",
};

export const VERDICT_LABELS: Record<string, string> = {
  likely_valid: "Likely valid",
  needs_more_evidence: "Needs more evidence",
  likely_false_positive: "Likely false positive",
  informational: "Informational",
};

export const PLATFORM_LABELS: Record<string, string> = {
  hackerone: "HackerOne",
  bugcrowd: "Bugcrowd",
  custom: "Custom / private",
  generic: "Generic",
};

export function platformProgramUrl(platform: string, handle: string | null): string | null {
  if (!handle) return null;
  if (platform === "hackerone") return `https://hackerone.com/${encodeURIComponent(handle)}`;
  if (platform === "bugcrowd") return `https://bugcrowd.com/${encodeURIComponent(handle)}`;
  return null;
}

export function formatBytes(n: number | null): string {
  if (n == null) return "";
  if (n < 1024) return `${n} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KB`;
  return `${(n / 1024 / 1024).toFixed(1)} MB`;
}
