import { afterEach, describe, expect, it, vi } from "vitest";
import { mockApi, error } from "../test/mockApi";
import { api, ApiError } from "./client";
import { formatBytes, platformProgramUrl } from "./labels";

afterEach(() => vi.unstubAllGlobals());

describe("api client", () => {
  it("returns the backend's error detail", async () => {
    mockApi({ "GET /api/findings/9": error(404, "Finding not found") });
    await expect(api.getFinding(9)).rejects.toMatchObject({ status: 404, message: "Finding not found" });
  });

  it("joins validation errors", async () => {
    vi.stubGlobal("fetch", vi.fn(async () =>
      new Response(JSON.stringify({ detail: [{ msg: "a" }, { msg: "b" }] }), { status: 422 })));
    await expect(api.listPrograms()).rejects.toThrow("a; b");
  });

  it("explains when the backend is down", async () => {
    vi.stubGlobal("fetch", vi.fn(async () => { throw new TypeError("network"); }));
    const err = await api.health().catch((e) => e);
    expect(err).toBeInstanceOf(ApiError);
    expect(err.status).toBe(0);
  });

  it("builds finding filters without empty values", async () => {
    const { calls } = mockApi({ "GET /api/findings": { total: 0, items: [] } });
    await api.listFindings({ program_id: 3, status: "", severity: "high", search: "" });
    expect(calls[0].path).toBe("/api/findings?program_id=3&severity=high");
  });

  it("builds audit queries and export URLs", async () => {
    const { calls } = mockApi({ "GET /api/audit": [] });
    await api.audit(50, { important: true, action: "finding.", program_id: 2, offset: 100 });
    expect(calls[0].path).toBe("/api/audit?limit=50&important=true&action=finding.&program_id=2&offset=100");
    expect(api.auditExportUrl({ decision: "blocked" })).toBe("/api/audit/export?limit=10000&decision=blocked");
  });

  it("sends safe-check confirmation and finding updates as JSON", async () => {
    const { calls } = mockApi({ "POST /api/programs/1/checks": { id: 5 }, "PATCH /api/findings/7": {} });
    await api.startChecks(1, { checks: ["cors"], max_requests: 10, max_targets: 5, confirm_authorized: true });
    await api.updateFinding(7, { status: "confirmed" });
    expect(calls[0].body).toEqual({ checks: ["cors"], max_requests: 10, max_targets: 5, confirm_authorized: true });
    expect(calls[1]).toMatchObject({ method: "PATCH", body: { status: "confirmed" } });
  });
});

describe("labels", () => {
  it("derives platform URLs from handles", () => {
    expect(platformProgramUrl("hackerone", "acme")).toBe("https://hackerone.com/acme");
    expect(platformProgramUrl("bugcrowd", "a b")).toBe("https://bugcrowd.com/a%20b");
    expect(platformProgramUrl("custom", "acme")).toBeNull();
    expect(platformProgramUrl("hackerone", null)).toBeNull();
  });

  it("formats sizes", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(3 * 1024 * 1024)).toBe("3.0 MB");
  });
});
