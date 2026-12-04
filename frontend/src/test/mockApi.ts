import { vi } from "vitest";

export interface Call {
  method: string;
  path: string;
  body: unknown;
}

type Handler = (body: unknown, path: string) => unknown | { __status: number; detail: string };

// Replace window.fetch with a tiny router: keys are "METHOD /path" (path without query) or "METHOD /path?query".
export function mockApi(routes: Record<string, Handler | unknown>) {
  const calls: Call[] = [];
  const fetchMock = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), "http://localhost");
    const method = (init?.method ?? "GET").toUpperCase();
    const body = init?.body ? JSON.parse(String(init.body)) : undefined;
    const full = url.pathname + url.search;
    calls.push({ method, path: full, body });
    const key = [`${method} ${full}`, `${method} ${url.pathname}`].find((k) => k in routes);
    if (!key) return new Response(JSON.stringify({ detail: `no mock for ${method} ${full}` }), { status: 404 });
    const value = routes[key];
    const result = typeof value === "function" ? (value as Handler)(body, full) : value;
    if (result && typeof result === "object" && "__status" in (result as object)) {
      const r = result as { __status: number; detail: string };
      return new Response(JSON.stringify({ detail: r.detail }), { status: r.__status });
    }
    if (result === undefined) return new Response(null, { status: 204 });
    return new Response(JSON.stringify(result), { status: 200, headers: { "Content-Type": "application/json" } });
  });
  vi.stubGlobal("fetch", fetchMock);
  return { calls, fetchMock };
}

export const error = (status: number, detail: string) => ({ __status: status, detail });
