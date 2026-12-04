import { useEffect, useState } from "react";
import { Link, useSearchParams } from "react-router";
import { api, type Asset, type EndpointPage, type Program, type ReconOptions, type Scan } from "../api/client";
import ControlledTesting from "../components/ControlledTesting";
import { useAsync } from "../api/useAsync";
import { Card, ErrorBox, PageTitle } from "../components/ui";

const input =
  "rounded-md border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-slate-100 outline-none focus:border-accent";

const DEFAULT_OPTIONS: ReconOptions = {
  passive: true,
  active: true,
  common_paths: true,
  use_subfinder: true,
  max_hosts: 50,
  max_requests: 2000,
  workers: 4,
};

const CATEGORY_LABELS: Record<string, string> = {
  login: "Login",
  register: "Registration",
  api_doc: "API docs",
  api: "API",
  page: "Pages",
  robots: "robots.txt",
  sitemap: "Sitemaps",
  security_txt: "security.txt",
  script: "Scripts",
  static: "Static",
};

export default function Recon() {
  const programs = useAsync(api.listPrograms);
  const [params, setParams] = useSearchParams();
  const selectedId = Number(params.get("program")) || programs.data?.[0]?.id || null;
  const program = programs.data?.find((p) => p.id === selectedId) ?? null;

  return (
    <>
      <PageTitle
        title="Reconnaissance"
        subtitle="Passive discovery first; active, read-only checks and controlled safe tests only on in-scope hosts, rate-limited and audited."
      />
      {programs.error && <ErrorBox message={programs.error} />}
      {programs.data?.length === 0 && (
        <Card>
          <p className="text-sm text-slate-400">Add a program and its scope first.</p>
        </Card>
      )}
      {!!programs.data?.length && (
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <label className="text-xs text-slate-400" htmlFor="recon-program">
            Program
          </label>
          <select
            id="recon-program"
            className={`${input} max-w-xs`}
            value={selectedId ?? ""}
            onChange={(e) => setParams({ program: e.target.value })}
          >
            {programs.data.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          {program && (
            <Link to={`/scope?program=${program.id}`} className="text-accent text-xs hover:underline">
              Edit scope
            </Link>
          )}
        </div>
      )}
      {program && <ProgramRecon key={program.id} program={program} />}
    </>
  );
}

function ProgramRecon({ program }: { program: Program }) {
  const scans = useAsync(() => api.listScans(program.id, 10, "recon"));
  const assets = useAsync(() => api.listAssets(program.id));
  const latest = scans.data?.[0];
  const running = latest?.status === "running" || latest?.status === "pending";

  // Poll while a scan is running; refresh results when it finishes.
  useEffect(() => {
    if (!running) return;
    const timer = window.setInterval(() => {
      scans.reload();
      assets.reload();
    }, 2000);
    return () => window.clearInterval(timer);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  const [wasRunning, setWasRunning] = useState(false);
  useEffect(() => {
    if (wasRunning && !running) assets.reload();
    setWasRunning(running);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  return (
    <div className="space-y-6">
      <div className="grid gap-6 xl:grid-cols-[380px_1fr]">
        <StartScan program={program} running={running} onStarted={scans.reload} />
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-white">Scan history</h2>
          {scans.error && <ErrorBox message={scans.error} />}
          {scans.data?.length === 0 && <p className="text-sm text-slate-500">No scans yet.</p>}
          <div className="space-y-3">
            {scans.data?.map((s) => <ScanRow key={s.id} scan={s} onStop={scans.reload} />)}
          </div>
        </Card>
      </div>
      <ControlledTesting program={program} reconRunning={running} />
      <AssetTable assets={assets.data} error={assets.error} />
      <EndpointBrowser programId={program.id} refreshKey={latest ? `${latest.id}-${latest.status}` : ""} />
    </div>
  );
}

function StartScan({ program, running, onStarted }: { program: Program; running: boolean; onStarted: () => void }) {
  const [options, setOptions] = useState<ReconOptions>(DEFAULT_OPTIONS);
  const [error, setError] = useState<string | null>(null);
  const tools = useAsync(api.integrations);
  const subfinder = tools.data?.find((t) => t.name === "subfinder");

  const flag = (key: keyof ReconOptions, label: string, hint: string) => (
    <label className="flex items-start gap-2 text-sm text-slate-300">
      <input
        type="checkbox"
        className="mt-1"
        checked={options[key] as boolean}
        onChange={(e) => setOptions({ ...options, [key]: e.target.checked })}
      />
      <span>
        {label}
        <span className="block text-xs text-slate-500">{hint}</span>
      </span>
    </label>
  );

  async function start() {
    const msg =
      `Start recon for "${program.name}"?\n\n` +
      (options.active
        ? `Active checks will send read-only GET requests to in-scope hosts (max ${options.max_requests} requests, ${program.max_requests_per_second} req/s per host).`
        : "Passive only: no requests will be sent to the target.");
    if (!window.confirm(msg)) return;
    setError(null);
    try {
      await api.startRecon(program.id, options);
      onStarted();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold text-white">New recon scan</h2>
      <div className="space-y-3">
        {flag("passive", "Passive discovery", "crt.sh, Wayback Machine (no traffic to the target)")}
        {flag(
          "use_subfinder",
          "Use subfinder",
          subfinder?.available ? `found at ${subfinder.path}` : `not installed: ${subfinder?.install_hint ?? ""}`,
        )}
        {flag("active", "Active checks", "is the host live? title, technologies, links")}
        {flag("common_paths", "Well-known files", "robots.txt, sitemap.xml, security.txt, API docs")}
        <div className="grid grid-cols-2 gap-2">
          <label className="text-xs text-slate-400">
            Max hosts
            <input
              type="number"
              min={1}
              max={500}
              className={`${input} w-full`}
              value={options.max_hosts}
              onChange={(e) => setOptions({ ...options, max_hosts: Number(e.target.value) })}
            />
          </label>
          <label className="text-xs text-slate-400">
            Max requests
            <input
              type="number"
              min={10}
              max={20000}
              className={`${input} w-full`}
              value={options.max_requests}
              onChange={(e) => setOptions({ ...options, max_requests: Number(e.target.value) })}
            />
          </label>
        </div>
        {error && <ErrorBox message={error} />}
        <button
          onClick={start}
          disabled={running}
          className="bg-accent text-ink-950 w-full rounded-md px-3 py-2 text-sm font-semibold disabled:opacity-50"
        >
          {running ? "Scan running…" : "Start recon"}
        </button>
      </div>
    </Card>
  );
}

const STATUS_STYLE: Record<string, string> = {
  running: "bg-accent/15 text-accent",
  pending: "bg-accent/15 text-accent",
  completed: "bg-ink-600 text-slate-200",
  stopped: "bg-warn/15 text-warn",
  failed: "bg-danger/15 text-danger",
};

function ScanRow({ scan, onStop }: { scan: Scan; onStop: () => void }) {
  const s = scan.stats;
  const active = scan.status === "running" || scan.status === "pending";
  const pct = s.hosts_total ? Math.round(((s.hosts_probed ?? 0) / s.hosts_total) * 100) : 0;

  return (
    <div className="border-ink-700 rounded-md border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-slate-400">#{scan.id}</span>
        <span className={`rounded px-2 py-0.5 font-mono text-xs ${STATUS_STYLE[scan.status] ?? ""}`}>{scan.status}</span>
        {active && <span className="text-xs text-slate-400">stage: {s.stage ?? "starting"}</span>}
        <span className="ml-auto text-xs text-slate-500">{new Date(scan.created_at).toLocaleString()}</span>
        {active && (
          <button
            onClick={async () => {
              await api.stopScan(scan.id);
              onStop();
            }}
            className="text-danger text-xs hover:underline"
          >
            Stop
          </button>
        )}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-slate-400">
        <span>hosts {s.hosts_found ?? 0}</span>
        <span className="text-accent">in-scope {s.in_scope_hosts ?? 0}</span>
        <span className="text-danger">out-of-scope {s.out_of_scope_hosts ?? 0}</span>
        <span>urls {s.urls_found ?? 0}</span>
        <span>
          probed {s.hosts_probed ?? 0}/{s.hosts_total ?? 0}
        </span>
        <span>live {s.live_hosts ?? 0}</span>
        <span>requests {s.requests ?? 0}</span>
      </div>
      {active && s.stage === "active" && (
        <div className="bg-ink-700 mt-2 h-1.5 overflow-hidden rounded">
          <div className="bg-accent h-full transition-all" style={{ width: `${pct}%` }} />
        </div>
      )}
      {scan.summary && !active && <p className="mt-2 text-xs whitespace-pre-line text-slate-400">{scan.summary}</p>}
      {!!s.errors?.length && (
        <details className="mt-2 text-xs text-slate-500">
          <summary className="cursor-pointer">{s.errors.length} note(s)</summary>
          <ul className="mt-1 list-disc space-y-1 pl-5">
            {s.errors.map((e, i) => (
              <li key={i} className="break-all">
                {e}
              </li>
            ))}
          </ul>
        </details>
      )}
    </div>
  );
}

function AssetTable({ assets, error }: { assets: Asset[] | null; error: string | null }) {
  const [showOut, setShowOut] = useState(false);
  const rows = (assets ?? []).filter((a) => showOut || a.in_scope);
  const outCount = (assets ?? []).filter((a) => !a.in_scope).length;

  return (
    <Card className="overflow-x-auto">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h2 className="text-sm font-semibold text-white">Assets ({assets?.length ?? 0})</h2>
        <label className="ml-auto flex items-center gap-2 text-xs text-slate-400">
          <input type="checkbox" checked={showOut} onChange={(e) => setShowOut(e.target.checked)} />
          Show out-of-scope ({outCount}) — recorded only, never contacted
        </label>
      </div>
      {error && <ErrorBox message={error} />}
      {rows.length === 0 && <p className="text-sm text-slate-500">No assets yet. Run a recon scan.</p>}
      {rows.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-slate-500 uppercase">
            <tr>
              <th className="pb-2">Host</th>
              <th className="pb-2">Scope</th>
              <th className="pb-2">Live</th>
              <th className="pb-2">Title</th>
              <th className="pb-2">Technologies</th>
              <th className="pb-2">Source</th>
            </tr>
          </thead>
          <tbody className="divide-ink-700 divide-y">
            {rows.map((a) => (
              <tr key={a.id} className={a.in_scope ? "" : "opacity-60"}>
                <td className="py-2 font-mono text-xs break-all text-slate-100">
                  {a.url ? (
                    <a href={a.url} target="_blank" rel="noreferrer" className="hover:text-accent">
                      {a.host}
                    </a>
                  ) : (
                    a.host
                  )}
                </td>
                <td className="py-2">
                  <span
                    title={a.scope_reason ?? ""}
                    className={`rounded px-2 py-0.5 font-mono text-[11px] ${a.in_scope ? "bg-accent/15 text-accent" : "bg-danger/15 text-danger"}`}
                  >
                    {a.in_scope ? "in" : "out"}
                  </span>
                </td>
                <td className="py-2 font-mono text-xs">
                  {a.is_live === null ? (
                    <span className="text-slate-600">—</span>
                  ) : a.is_live ? (
                    <span className="text-accent">{a.http_status}</span>
                  ) : (
                    <span className="text-slate-500">down</span>
                  )}
                </td>
                <td className="max-w-56 truncate py-2 text-slate-300" title={a.title ?? ""}>
                  {a.title ?? ""}
                </td>
                <td className="py-2">
                  <div className="flex flex-wrap gap-1">
                    {a.technologies.map((t) => (
                      <span key={t} className="bg-ink-700 rounded px-1.5 py-0.5 text-[11px] text-slate-300">
                        {t}
                      </span>
                    ))}
                  </div>
                </td>
                <td className="py-2 text-xs text-slate-500">{a.source}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function EndpointBrowser({ programId, refreshKey }: { programId: number; refreshKey: string }) {
  const [category, setCategory] = useState<string>("");
  const [search, setSearch] = useState("");
  const [data, setData] = useState<EndpointPage | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    const t = window.setTimeout(() => {
      api
        .listEndpoints(programId, { category: category || undefined, search: search || undefined })
        .then((d) => {
          setData(d);
          setError(null);
        })
        .catch((e: Error) => setError(e.message));
    }, 250);
    return () => window.clearTimeout(t);
  }, [programId, category, search, refreshKey]);

  const categories = Object.entries(data?.categories ?? {}).sort((a, b) => b[1] - a[1]);

  return (
    <Card className="overflow-x-auto">
      <h2 className="mb-3 text-sm font-semibold text-white">Attack surface (in-scope URLs)</h2>
      <div className="mb-3 flex flex-wrap gap-2">
        <button
          onClick={() => setCategory("")}
          className={`rounded px-2 py-1 text-xs ${category === "" ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
        >
          All
        </button>
        {categories.map(([c, n]) => (
          <button
            key={c}
            onClick={() => setCategory(c)}
            className={`rounded px-2 py-1 text-xs ${category === c ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
          >
            {CATEGORY_LABELS[c] ?? c} ({n})
          </button>
        ))}
        <input
          className={`${input} ml-auto w-56 py-1 text-xs`}
          placeholder="Filter URLs…"
          aria-label="Filter URLs"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
      </div>
      {error && <ErrorBox message={error} />}
      {data?.items.length === 0 && <p className="text-sm text-slate-500">Nothing here yet.</p>}
      {!!data?.items.length && (
        <>
          <table className="w-full text-left text-xs">
            <thead className="text-slate-500 uppercase">
              <tr>
                <th className="pb-2">URL</th>
                <th className="pb-2">Type</th>
                <th className="pb-2">Status</th>
                <th className="pb-2">Source</th>
              </tr>
            </thead>
            <tbody className="divide-ink-700 divide-y font-mono">
              {data.items.map((e) => (
                <tr key={e.id}>
                  <td className="py-1.5 break-all text-slate-200">{e.url}</td>
                  <td className="py-1.5 text-slate-400">{CATEGORY_LABELS[e.category] ?? e.category}</td>
                  <td className="py-1.5 text-slate-400">{e.status_code ?? "—"}</td>
                  <td className="py-1.5 text-slate-500">{e.source}</td>
                </tr>
              ))}
            </tbody>
          </table>
          {data.total > data.items.length && (
            <p className="mt-2 text-xs text-slate-500">
              Showing {data.items.length} of {data.total}. Use the filter to narrow down.
            </p>
          )}
        </>
      )}
    </Card>
  );
}
