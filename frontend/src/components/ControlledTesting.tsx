import { useEffect, useState } from "react";
import { Link } from "react-router";
import { api, type Program, type Scan } from "../api/client";
import { useAsync } from "../api/useAsync";
import { Button, Card, ErrorBox, inputClass } from "./ui";

// Safe, non-destructive checks against in-scope recon results (headers, CORS, redirects, reflection, .git).
export default function ControlledTesting({
  program,
  reconRunning,
  network = true,
}: {
  program: Program;
  reconRunning: boolean;
  network?: boolean;
}) {
  const checks = useAsync(api.listChecks);
  const scans = useAsync(() => api.listScans(program.id, 5, "safe_checks"), [program.id]);
  const [selected, setSelected] = useState<string[] | null>(null);
  const [maxRequests, setMaxRequests] = useState(300);
  const [authorized, setAuthorized] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const latest = scans.data?.[0];
  const running = latest?.status === "running" || latest?.status === "pending";
  const chosen = selected ?? checks.data?.map((c) => c.id) ?? [];

  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(scans.reload, 2000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  function toggle(id: string) {
    setSelected(chosen.includes(id) ? chosen.filter((c) => c !== id) : [...chosen, id]);
  }

  async function start() {
    if (!window.confirm(
      `Run ${chosen.length} safe check(s) on the in-scope, live hosts and endpoints of "${program.name}"?\n\n` +
        `Only read-only GET requests are sent (max ${maxRequests}, ${program.max_requests_per_second} req/s per host), ` +
        "each one scope-checked and audited.",
    )) return;
    setError(null);
    try {
      await api.startChecks(program.id, { checks: chosen, max_requests: maxRequests, max_targets: 50, confirm_authorized: authorized });
      scans.reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <div className="flex flex-wrap items-center gap-2">
        <h2 className="text-sm font-semibold text-white">Controlled testing · safe checks</h2>
        <span className="text-xs text-slate-500">uses the in-scope results of the recon scans above</span>
      </div>
      <div className="mt-3 grid gap-6 xl:grid-cols-[380px_1fr]">
        <div className="space-y-3">
          {checks.error && <ErrorBox message={checks.error} />}
          {checks.data?.map((c) => (
            <label key={c.id} className="flex items-start gap-2 text-sm text-slate-300">
              <input type="checkbox" className="mt-1" checked={chosen.includes(c.id)} onChange={() => toggle(c.id)} />
              <span>
                {c.name}
                <span className="block text-xs text-slate-500">{c.description}</span>
              </span>
            </label>
          ))}
          <label className="block text-xs text-slate-400">
            Max requests
            <input
              type="number"
              min={5}
              max={5000}
              className={inputClass}
              value={maxRequests}
              onChange={(e) => setMaxRequests(Number(e.target.value))}
            />
          </label>
          <label className="border-warn/40 bg-warn/5 flex items-start gap-2 rounded-md border p-2 text-xs text-slate-300">
            <input type="checkbox" className="mt-0.5" checked={authorized} onChange={(e) => setAuthorized(e.target.checked)} />
            <span>
              I confirm that <strong>{program.name}</strong>'s policy authorizes testing of its in-scope assets (or this is
              my own local practice lab).
            </span>
          </label>
          {error && <ErrorBox message={error} />}
          <Button
            onClick={start}
            disabled={running || reconRunning || !authorized || chosen.length === 0 || !network}
            className="w-full"
          >
            {!network
              ? "Network features are disabled"
              : running
                ? "Checks running…"
                : reconRunning
                  ? "Wait for recon to finish"
                  : "Run safe checks"}
          </Button>
        </div>
        <div className="space-y-3">
          {scans.data?.length === 0 && <p className="text-sm text-slate-500">No safe-check runs yet.</p>}
          {scans.data?.map((scan) => <CheckScanRow key={scan.id} scan={scan} programId={program.id} onStop={scans.reload} />)}
        </div>
      </div>
    </Card>
  );
}

function CheckScanRow({ scan, programId, onStop }: { scan: Scan; programId: number; onStop: () => void }) {
  const s = scan.stats;
  const active = scan.status === "running" || scan.status === "pending";
  const pct = s.targets_total ? Math.round(((s.targets_done ?? 0) / s.targets_total) * 100) : 0;
  return (
    <div className="border-ink-700 rounded-md border p-3 text-sm">
      <div className="flex flex-wrap items-center gap-2">
        <span className="font-mono text-slate-400">#{scan.id}</span>
        <span className="bg-ink-700 rounded px-2 py-0.5 font-mono text-xs text-slate-300">{scan.status}</span>
        <span className="text-xs text-slate-500">{(scan.options as { checks?: string[] }).checks?.join(", ")}</span>
        <span className="ml-auto text-xs text-slate-500">{new Date(scan.created_at).toLocaleString()}</span>
        {active && (
          <button
            className="text-danger text-xs hover:underline"
            onClick={async () => {
              await api.stopScan(scan.id);
              onStop();
            }}
          >
            Stop
          </button>
        )}
      </div>
      <div className="mt-2 flex flex-wrap gap-x-4 font-mono text-xs text-slate-400">
        <span>targets {s.targets_done ?? 0}/{s.targets_total ?? 0}</span>
        <span>requests {s.requests ?? 0}</span>
        <span className="text-warn">new findings {s.findings_new ?? 0}</span>
        <span>updated {s.findings_updated ?? 0}</span>
        {!!s.skipped_out_of_scope && <span className="text-danger">skipped (out of scope) {s.skipped_out_of_scope}</span>}
      </div>
      {active && (
        <div className="bg-ink-700 mt-2 h-1.5 overflow-hidden rounded">
          <div className="bg-accent h-full transition-all" style={{ width: `${pct}%` }} />
        </div>
      )}
      {scan.summary && !active && <p className="mt-2 text-xs whitespace-pre-line text-slate-400">{scan.summary}</p>}
      {!active && (s.findings_new ?? 0) + (s.findings_updated ?? 0) > 0 && (
        <Link to={`/findings?program=${programId}`} className="text-accent mt-1 inline-block text-xs hover:underline">
          Review findings →
        </Link>
      )}
    </div>
  );
}
