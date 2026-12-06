import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { MemoryRouter } from "react-router";
import type { AnalysisRun } from "../api/client";
import { finding, program } from "../test/fixtures";
import { error, mockApi } from "../test/mockApi";
import Analysis from "./Analysis";
import Findings from "./Findings";

afterEach(() => {
  cleanup();
  vi.unstubAllGlobals();
});

const completedRun: AnalysisRun = {
  id: 7,
  program_id: 1,
  status: "completed",
  stage: "done",
  progress: 100,
  options: {},
  modules: {
    injection: { name: "Injection", status: "completed", signals: 4 },
    web_api: { name: "Web and API security", status: "completed", signals: 2 },
  },
  stats: {
    context: { endpoints: 12, parameters: 9, exchanges: 3, assets: 2, sensitive_endpoints: 4,
      rejected: { assets: 1, endpoints: 0, exchanges: 1 } },
    lab_mode: false,
    results: {
      by_classification: { needs_review: 1, hypothesis: 5, false_positive: 2 },
      by_category: { sqli: 1 },
      by_severity: { critical: 1 },
      top: [{ module: "injection", category: "sqli", title: "Database error message in response",
        url: "https://app.acme.test/items", strength: "strong", confidence: 0.7, severity: "critical",
        classification: "needs_review", priority: 3 }],
      secure_observations: [{ title: "Session cookie is hardened", url: "https://app.acme.test/", category: "session_management" }],
    },
  },
  log: [{ at: "2026-12-05T10:00:00Z", stage: "scope_import", message: "Scope imported" }],
  summary: "Analysed 12 URLs. 1 need review.",
  error: null,
  created_at: "2026-12-05T10:00:00Z",
  started_at: "2026-12-05T10:00:00Z",
  finished_at: "2026-12-05T10:00:05Z",
  scope_import: null,
};

const overviewRoutes = {
  "GET /api/analysis/runs": [completedRun],
  "GET /api/programs/1/restrictions": {
    automated_testing_allowed: false, max_requests_per_second: 2, required_headers: { "X-Bug-Bounty": "me" },
    excluded_categories: ["security_misconfiguration"], excluded_reasons: {}, forbidden_activities: ["brute_force"],
    notes: ["The policy restricts automated testing."], policy_text: "No automated scanning.", allowed_methods: "GET",
  },
  "GET /api/programs/1/scope-registry": {
    counts: { in_scope: 3, out_of_scope: 1, unknown: 2, invalid: 0 },
    excluded_assets: [{ id: 4, host: "admin.acme.test", url: null, scope_status: "out_of_scope", reason: "matches an out-of-scope rule" }],
    out_of_scope_rules: [{ id: 2, target_type: "domain", value: "admin.acme.test", notes: null }],
  },
};

describe("Analysis page", () => {
  it("previews scope, starts an analysis and shows progress, modules and results", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "POST /api/analysis/scope-preview": {
        entries: [
          { line: 1, list: "in_scope", raw: "*.acme.test", status: "valid", target_type: "wildcard", value: "*.acme.test", reason: "" },
          { line: 1, list: "out_of_scope", raw: "***", status: "invalid", target_type: null, value: null, reason: "ambiguous wildcard" },
        ],
        valid: 1, invalid: 1, duplicate: 0,
      },
      "POST /api/analysis/start": { ...completedRun, status: "pending", progress: 3 },
      "GET /api/analysis/runs/7": completedRun,
      ...overviewRoutes,
    });
    render(<MemoryRouter><Analysis /></MemoryRouter>);
    await screen.findByRole("option", { name: "Acme" });
    fireEvent.change(screen.getByLabelText("In scope"), { target: { value: "*.acme.test" } });
    fireEvent.change(screen.getByLabelText("Out of scope"), { target: { value: "***" } });
    fireEvent.click(screen.getByText("Preview scope"));
    expect(await screen.findByText(/invalid: ambiguous wildcard/)).toBeTruthy();

    fireEvent.click(screen.getByText("START ANALYSIS"));
    expect(await screen.findByText("Database error message in response")).toBeTruthy();
    const start = calls.find((c) => c.path === "/api/analysis/start");
    expect(start?.body).toMatchObject({ program_id: 1, in_scope: "*.acme.test", out_of_scope: "***" });
    expect(screen.getAllByText("Analysed 12 URLs. 1 need review.").length).toBeGreaterThan(0);
    expect(screen.getByText("Web and API security")).toBeTruthy();
    expect(screen.getByText(/public program \(passive only\)/)).toBeTruthy();
    // Program overview: registry, restrictions, report links.
    expect(await screen.findByText(/restricted \(passive only\)/)).toBeTruthy();
    expect(screen.getByText(/admin.acme.test \(matches an out-of-scope rule\)/)).toBeTruthy();
    const pdf = screen.getByText("Technical · PDF").closest("a");
    expect(pdf?.getAttribute("href")).toBe("/api/programs/1/analysis-report?kind=technical&format=pdf");
  });

  it("shows the backend error when no valid in-scope entry is given", async () => {
    mockApi({
      "GET /api/programs": [],
      "POST /api/analysis/start": error(422, "No valid in-scope entries: authorization unclear"),
    });
    render(<MemoryRouter><Analysis /></MemoryRouter>);
    fireEvent.change(screen.getByLabelText("Program name"), { target: { value: "New one" } });
    fireEvent.click(screen.getByText("START ANALYSIS"));
    expect(await screen.findByText(/authorization unclear/)).toBeTruthy();
  });

  it("offers Resume for an interrupted run", async () => {
    const interrupted = { ...completedRun, status: "interrupted" as const, stats: {}, summary: null };
    const { calls } = mockApi({
      "GET /api/programs": [program],
      ...overviewRoutes,
      "GET /api/analysis/runs": [interrupted],
      "GET /api/analysis/runs/7": interrupted,
      "POST /api/analysis/runs/7/resume": { ...interrupted, status: "pending" },
    });
    render(<MemoryRouter><Analysis /></MemoryRouter>);
    fireEvent.click(await screen.findByText("#7"));
    fireEvent.click(await screen.findByText("Resume"));
    await waitFor(() => expect(calls.some((c) => c.path === "/api/analysis/runs/7/resume")).toBe(true));
  });
});

describe("Findings classification", () => {
  it("filters by evidence classification and shows the badge", async () => {
    const { calls } = mockApi({
      "GET /api/programs": [program],
      "GET /api/findings": { total: 1, items: [{ ...finding, classification: "verified_local_lab" }] },
    });
    render(<MemoryRouter initialEntries={["/findings?classification=needs_review"]}><Findings /></MemoryRouter>);
    expect(await screen.findByText("Verified (lab)")).toBeTruthy();
    expect(calls.some((c) => c.path.includes("classification=needs_review"))).toBe(true);
  });
});
