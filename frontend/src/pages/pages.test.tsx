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
        programs: 2, total_assets: 10, in_scope_assets: 8, out_of_scope_assets: 2, live_assets: 5,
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
    };
    mockApi({ "GET /api/dashboard": data, "GET /api/audit": [], "GET /api/scans": [] });
    renderAt("/", <Dashboard />);
    expect(await screen.findByText("Reflected XSS in search")).toBeTruthy();
    expect(screen.getByText(/Emergency stop is active/)).toBeTruthy();
    expect(screen.getByText("6 (1)")).toBeTruthy();
    expect(screen.getByText("Cross-Site Scripting")).toBeTruthy();
    expect(screen.getByText(/20 scope-approved requests/)).toBeTruthy();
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
    fireEvent.click(await screen.findByRole("button", { name: "Confirm" }));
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
    renderAt("/", <ControlledTesting program={program} reconRunning={false} />);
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
  it("edits and saves a draft, offering downloads", async () => {
    const report: Report = {
      id: 4, finding_id: 7, program_id: 1, title: "XSS", platform: "hackerone", status: "draft",
      content_markdown: "# XSS", warnings: [], created_at: "2026-12-01T00:00:00Z", updated_at: null,
    };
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
    expect(screen.getByText("Download .md").getAttribute("href")).toBe("/api/reports/4/export?format=markdown");
    expect(screen.getByText("Download .html").getAttribute("href")).toBe("/api/reports/4/export?format=html");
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
