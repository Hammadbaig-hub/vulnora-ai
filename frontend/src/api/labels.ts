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
};

export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;
export const FINDING_STATUSES = ["potential", "confirmed", "false_positive", "duplicate", "reported"] as const;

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
