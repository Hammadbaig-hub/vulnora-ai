import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter, Route, Routes } from "react-router";
import type { Dashboard as DashboardData, Report } from "../api/client";
import ControlledTesting from "../components/ControlledTesting";
import { detail, finding, program } from "../test/fixtures";
import { error, mockApi } from "../test/mockApi";
import AuditLog from "./AuditLog";
import Dashboard from "./Dashboard";
import Findings from "./Findings";
import Programs from "./Programs";
import Reports from "./Reports";
import Scope from "./Scope";
import Recon from "./Recon";
import AIAnalysisPage from "./AIAnalysis";

function renderAt(path: string, element: React.ReactNode, route = "*") {
  return render(
    <MemoryRouter initialEntries={[path]}>
      <Routes>
        <Route path={route} element={element} />
      </Routes>
    </MemoryRouter>,
  );
}

beforeEach(() => {
  vi.spyOn(window, "confirm").mockReturnValue(true);
});
afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

describe("Dashboard", () => {
  it("shows live statistics from /api/dashboard", async () => {
    const data: DashboardData = {
      stats: {
        programs: 2, active_programs: 1, archived_programs: 1, imported_assets: 4, findings_new: 1,
        findings_needs_review: 2, findings_submitted: 0, total_assets: 10, in_scope_assets: 8, out_of_scope_assets: 2, live_assets: 5,
        endpoints_total: 40, out_of_scope_blocked: 3, findings_total: 4, findings_confirmed: 1,
        findings_potential: 3, findings_false_positive: 0, scans_total: 6, reports_total: 1,
      },
      findings_by_severity: { high: 2, low: 2 },
      findings_by_status: { potential: 3, confirmed: 1 },
      findings_by_category: { xss: 3, cors_misconfiguration: 1 },
      reports_by_status: { draft: 1 },
      active_scans: 1,
      emergency_stop: true,
      activity: [{ date: "2026-12-04", actions: 5, requests: 20, blocked: 1 }],
      programs: [{ id: 1, name: "Acme", platform: "hackerone", is_active: true, in_scope_assets: 8, findings: 4, open_findings: 4 }],
      recent_findings: [finding],
      recent_scope_decisions: [{
        id: 9, timestamp: "2026-12-04T10:00:00Z", actor: "recon", action: "scope.check", target: "https://evil.test/",
        decision: "blocked", program_id: 1, details: { reason: "not covered by any in-scope rule (default deny)" },
      }],
      network_features: false,
    };
    mockApi({ "GET /api/dashboard": data, "GET /api/audit": [], "GET /api/scans": [] });
    renderAt("/", <Dashboard />);
    expect(await screen.findByText("Reflected XSS in search")).toBeTruthy();
    expect(screen.getByText(/Emergency stop is active/)).toBeTruthy();
    expect(screen.getByText("6 (1)")).toBeTruthy();
    expect(screen.getByText("Cross-Site Scripting")).toBeTruthy();
    expect(screen.getByText(/20 scope-approved requests/)).toBeTruthy();
    expect(screen.getByText("2 (1)")).toBeTruthy();
    expect(screen.getByText("1 / 2")).toBeTruthy();
    expect(screen.getByText("https://evil.test/")).toBeTruthy();
    expect(screen.getByText("network features disabled")).toBeTruthy();
  });
});

describe("Findings", () => {
  it("lists findings, opens one and shows a backend refusal", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/findings": { total: 1, items: [finding] },
      "GET /api/findings/7": detail,
      "PATCH /api/findings/7": error(409, "Add evidence before marking a finding as confirmed"),
    });
    renderAt("/findings?id=7", <Findings />);
    expect(await screen.findByText("1 finding(s)")).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: "Confirm (human review)" }));
    expect(await screen.findByText(/Add evidence before marking/)).toBeTruthy();
    expect(calls.find((c) => c.method === "PATCH")?.body).toEqual({ status: "confirmed" });
  });

  it("adds a note as evidence", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/findings": { total: 1, items: [finding] },
      "GET /api/findings/7": detail,
      "POST /api/findings/7/evidence": { id: 1 },
    });
    renderAt("/findings?id=7", <Findings />);
    fireEvent.change(await screen.findByPlaceholderText("What did you observe?"), { target: { value: "seen twice" } });
    fireEvent.change(screen.getByPlaceholderText("Short summary"), { target: { value: "manual check" } });
    fireEvent.click(screen.getByRole("button", { name: "Save evidence" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toEqual({ kind: "note", summary: "manual check", text: "seen twice" });
  });

  it("runs a rules-only review", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/findings": { total: 1, items: [finding] },
      "GET /api/findings/7": detail,
      "POST /api/findings/7/review": {
        verdict: "needs_more_evidence", confidence: 0.3, reasons: ["No evidence is attached."],
        duplicate_candidates: [], engine: "rules", notes: [], finding,
      },
    });
    renderAt("/findings?id=7", <Findings />);
    fireEvent.click(await screen.findByLabelText(/use AI model/));
    fireEvent.click(screen.getByRole("button", { name: "Run review" }));
    expect(await screen.findByText("Needs more evidence")).toBeTruthy();
    expect(screen.getByText("No evidence is attached.")).toBeTruthy();
    expect(calls.find((c) => c.path.endsWith("/review"))?.body).toEqual({ use_ai: false });
  });
});

describe("Controlled testing", () => {
  it("requires the authorization confirmation before starting", async () => {
    const { calls } = mockApi({
      "GET /api/checks": [
        { id: "headers", name: "Headers", description: "d", max_requests_per_target: 1 },
        { id: "cors", name: "CORS", description: "d", max_requests_per_target: 1 },
      ],
      "GET /api/scans": [],
      "POST /api/programs/1/checks": { id: 3, status: "pending", stats: {}, options: {} },
    });
    renderAt("/", <ControlledTesting program={program} reconRunning={false} network />);
    const run = await screen.findByRole("button", { name: "Run safe checks" });
    await screen.findByText("Headers");
    expect((run as HTMLButtonElement).disabled).toBe(true);
    fireEvent.click(screen.getByLabelText(/^CORS/));
    fireEvent.click(screen.getByText(/policy authorizes testing/));
    expect((run as HTMLButtonElement).disabled).toBe(false);
    fireEvent.click(run);
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({ checks: ["headers"], confirm_authorized: true });
  });
});

describe("Reports", () => {
  const report: Report = {
    id: 4, finding_id: 7, program_id: 1, title: "XSS", platform: "hackerone", status: "draft",
    content_markdown: "# XSS", warnings: [], created_at: "2026-12-01T00:00:00Z", updated_at: null,
  };

  it("edits and saves a draft; exports stay locked until approval", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/reports": [report],
      "GET /api/reports/4": report,
      "PATCH /api/reports/4": (body: unknown) => ({ ...report, ...(body as object) }),
    });
    renderAt("/reports?id=4", <Reports />);
    const textarea = await screen.findByLabelText("Report markdown");
    const save = screen.getByRole("button", { name: "Save" }) as HTMLButtonElement;
    expect(save.disabled).toBe(true);
    fireEvent.change(textarea, { target: { value: "# XSS\n\nMore detail" } });
    fireEvent.click(save);
    await waitFor(() => expect(calls.some((c) => c.method === "PATCH")).toBe(true));
    expect(calls.find((c) => c.method === "PATCH")?.body).toMatchObject({ content_markdown: "# XSS\n\nMore detail" });
    expect(screen.getByText("Download .pdf").getAttribute("href")).toBeNull();      // locked while draft
    expect((screen.getByRole("button", { name: "Copy Markdown" }) as HTMLButtonElement).disabled).toBe(true);
  });

  it("approved reports can be exported as md, html and pdf", async () => {
    mockApi({
      "GET /api/programs": [program],
      "GET /api/reports": [{ ...report, status: "approved" }],
      "GET /api/reports/4": { ...report, status: "approved" },
    });
    renderAt("/reports?id=4", <Reports />);
    expect((await screen.findByText("Download .md")).getAttribute("href")).toBe("/api/reports/4/export?format=markdown");
    expect(screen.getByText("Download .html").getAttribute("href")).toBe("/api/reports/4/export?format=html");
    expect(screen.getByText("Download .pdf").getAttribute("href")).toBe("/api/reports/4/export?format=pdf");
  });

  it("shows the backend refusal when approving an unconfirmed finding", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/reports": [report],
      "GET /api/reports/4": report,
      "PATCH /api/reports/4": error(409, "The finding is 'potential'. Confirm it by human review"),
    });
    renderAt("/reports?id=4", <Reports />);
    fireEvent.click(await screen.findByRole("button", { name: "Approve" }));
    expect(await screen.findByText(/Confirm it by human review/)).toBeTruthy();
    expect(calls.find((c) => c.method === "PATCH")?.body).toMatchObject({ status: "approved" });
  });
});

describe("Programs", () => {
  it("creates a program with a platform handle", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [],
      "POST /api/programs": { ...program, id: 2 },
    });
    renderAt("/programs", <Programs />);
    fireEvent.change(await screen.findByLabelText("Name"), { target: { value: "Acme" } });
    fireEvent.change(screen.getByLabelText(/Program handle/), { target: { value: "acme" } });
    fireEvent.click(screen.getByRole("button", { name: "Add program" }));
    await waitFor(() => expect(calls.some((c) => c.method === "POST")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({
      name: "Acme", platform: "hackerone", platform_handle: "acme", program_url: "https://hackerone.com/acme",
    });
  });
});

describe("Audit log", () => {
  it("filters by area and exports with the same filters", async () => {
    const { calls } = mockApi({ "GET /api/programs": [], "GET /api/audit": [] });
    renderAt("/audit", <AuditLog />);
    fireEvent.change(await screen.findByLabelText("Area"), { target: { value: "finding." } });
    await waitFor(() => expect(calls.some((c) => c.path.includes("action=finding."))).toBe(true));
    expect(screen.getByText("Export CSV").getAttribute("href")).toBe(
      "/api/audit/export?limit=10000&important=true&action=finding.",
    );
  });
});

describe("Programs archive", () => {
  it("archives a program after confirmation", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/programs/1/summary": {
        program_id: 1, scope_rules: 2, in_scope_rules: 1, assets: 0, in_scope_assets: 0, live_assets: 0, endpoints: 0,
        scans: 0, findings: 0, findings_open: 0, reports: 0, last_scan_at: null,
      },
      "POST /api/programs/1/archive": { ...program, archived: true, is_active: false },
    });
    renderAt("/programs", <Programs />);
    fireEvent.click(await screen.findByRole("button", { name: "Archive" }));
    await waitFor(() => expect(calls.some((c) => c.path === "/api/programs/1/archive")).toBe(true));
  });
});

describe("Scope import preview", () => {
  it("previews before saving and shows warnings", async () => {
    const preview = {
      format: "text", dry_run: true, import_id: null, added: [], skipped_existing: 0, assets_reclassified: 0,
      warnings: ["'foo' is a single-label hostname"],
      preview: [
        { rule_type: "in_scope", target_type: "wildcard", value: "*.acme.test", notes: null, exists: false },
        { rule_type: "out_of_scope", target_type: "domain", value: "admin.acme.test", notes: null, exists: true },
      ],
    };
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/programs/1/scope": [],
      "GET /api/scope/status": { emergency_stop: false, network_features: false, global_max_requests_per_second: 2, forbidden_methods: [] },
      "GET /api/programs/1/scope/imports": [],
      "POST /api/programs/1/scope/import": (body: unknown) =>
        (body as { dry_run: boolean }).dry_run ? preview : { ...preview, dry_run: false, import_id: 1, added: [] },
    });
    renderAt("/scope?program=1", <Scope />);
    fireEvent.change(await screen.findByLabelText("Scope data"), { target: { value: "*.acme.test\n!admin.acme.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Preview" }));
    expect(await screen.findByText("*.acme.test")).toBeTruthy();
    expect(screen.getByText(/single-label hostname/)).toBeTruthy();
    expect(calls.filter((c) => c.method === "POST")).toHaveLength(1);           // nothing saved yet
    fireEvent.click(screen.getByRole("button", { name: "Save 1 rule(s)" }));
    await waitFor(() => expect(calls.filter((c) => c.method === "POST")).toHaveLength(2));
    expect(calls.filter((c) => c.method === "POST")[1].body).toMatchObject({ dry_run: false });
  });
});

describe("Reconnaissance", () => {
  const base = {
    "GET /api/programs": [program],
    "GET /api/scans": [],
    "GET /api/integrations": [],
    "GET /api/checks": [],
    "GET /api/programs/1/endpoints": { total: 0, items: [], categories: {} },
    "GET /api/programs/1/assets": [{
      id: 3, program_id: 1, host: "app.acme.test", url: null, asset_type: "web", source: "import:subs",
      in_scope: true, scope_reason: "matches an in-scope rule", is_live: null, http_status: null, title: "App",
      web_server: null, technologies: ["nginx"], last_checked_at: null, discovered_at: "2026-12-01T00:00:00Z",
      verification_status: "unverified", updated_at: null,
      history: [{ at: "2026-12-01T00:00:00Z", source: "import:subs", changes: { created: [null, "import:subs"] } }],
    }],
  };

  it("keeps recon disabled until network features are enabled", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/scope/status": { emergency_stop: false, network_features: false, global_max_requests_per_second: 2, forbidden_methods: [] },
      "POST /api/scope/network": { emergency_stop: false, network_features: true, global_max_requests_per_second: 2, forbidden_methods: [] },
    });
    renderAt("/recon?program=1", <Recon />);
    const blocked = await screen.findAllByRole("button", { name: "Network features are disabled" });
    expect(blocked).toHaveLength(2);                                  // recon + safe checks
    expect(blocked.every((b) => (b as HTMLButtonElement).disabled)).toBe(true);
    expect(await screen.findByText("app.acme.test")).toBeTruthy();
    expect(screen.getByText("unverified")).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: "Enable network features" }));
    await waitFor(() => expect(calls.some((c) => c.path === "/api/scope/network")).toBe(true));
    expect(calls.find((c) => c.path === "/api/scope/network")?.body).toMatchObject({ enabled: true });
  });

  it("imports assets and excludes one", async () => {
    const { calls } = mockApi({
      ...base,
      "GET /api/scope/status": { emergency_stop: false, network_features: false, global_max_requests_per_second: 2, forbidden_methods: [] },
      "POST /api/programs/1/assets/import": {
        format: "text", assets_created: 2, assets_updated: 0, assets_unchanged: 0, endpoints_created: 0,
        in_scope: 1, out_of_scope: 1, errors: ["row 3: invalid hostname"],
      },
      "POST /api/programs/1/assets/3/exclude": {},
    });
    renderAt("/recon?program=1", <Recon />);
    fireEvent.click(await screen.findByRole("button", { name: "Import assets" }));
    fireEvent.change(screen.getByLabelText("Asset data"), { target: { value: "a.acme.test\nb.other.test" } });
    fireEvent.click(screen.getByRole("button", { name: "Import" }));
    expect(await screen.findByText(/row 3: invalid hostname/)).toBeTruthy();
    expect(calls.find((c) => c.path.endsWith("/assets/import"))?.body).toMatchObject({ source_label: "manual" });
    fireEvent.click(screen.getByRole("button", { name: "Exclude" }));
    await waitFor(() => expect(calls.some((c) => c.path.endsWith("/assets/3/exclude"))).toBe(true));
    expect(screen.getByText("Export CSV").getAttribute("href")).toBe("/api/programs/1/assets/export");
  });
});

describe("AI hypotheses", () => {
  it("accepting a hypothesis opens the new unverified finding", async () => {
    const analysis = {
      id: 5, program_id: 1, kind: "attack_surface", status: "completed", engine: "rules", summary: "s",
      notes: [], input_stats: { assets: 1, endpoints: 2 }, error: null, duration_ms: 3,
      created_at: "2026-12-01T00:00:00Z", finished_at: "2026-12-01T00:00:01Z",
      result: { hypotheses: [{
        category: "xss", title: "Reflected input candidate 'q'", target_url: "https://app.acme.test/s?q=1",
        rationale: "free text", safe_checks: [], priority: "low", confidence: 0.2, suggested_severity: "info",
        fp_warnings: ["Unverified hypothesis: nothing has been tested or confirmed."], evidence_refs: ["recon: x"],
      }] },
    };
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/ai/settings": { provider: "none", base_url: "", model: "m", api_key_set: false, api_key_hint: null, is_local: true },
      "GET /api/programs/1/ai/analyses": [analysis],
      "POST /api/ai/analyses/5/hypotheses/0/review": { analysis_id: 5, index: 0, decision: "accept", finding_id: 11 },
      "GET /api/findings": { total: 0, items: [] },
      "GET /api/findings/11": { ...detail, id: 11, status: "needs_review" },
    });
    render(
      <MemoryRouter initialEntries={["/ai?program=1"]}>
        <Routes>
          <Route path="/ai" element={<AIAnalysisPage />} />
          <Route path="/findings" element={<Findings />} />
        </Routes>
      </MemoryRouter>,
    );
    expect(await screen.findByText(/nothing has been tested or confirmed/)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: /Accept as unverified finding/ }));
    await waitFor(() => expect(calls.some((c) => c.path === "/api/findings/11")).toBe(true));
    expect(calls.find((c) => c.method === "POST")?.body).toMatchObject({ decision: "accept" });
  });
});
