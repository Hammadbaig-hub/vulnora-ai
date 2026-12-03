import { Link } from "react-router";
import { api } from "../api/client";
import { useAsync } from "../api/useAsync";
import { Card, DecisionBadge, ErrorBox, PageTitle, StatCard } from "../components/ui";

export default function Dashboard() {
  const stats = useAsync(api.stats);
  const audit = useAsync(() => api.audit(10, { important: true }));
  const scans = useAsync(() => api.listScans(undefined, 5));
  const s = stats.data;

  return (
    <>
      <PageTitle title="Dashboard" subtitle="Live numbers from the local database." />
      {stats.error && <ErrorBox message={stats.error} />}

      {s && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <StatCard label="Programs" value={s.programs} />
          <StatCard label="Discovered assets" value={s.total_assets} />
          <StatCard label="In-scope assets" value={s.in_scope_assets} tone="good" />
          <StatCard label="Live in-scope hosts" value={s.live_assets} tone="good" />
          <StatCard label="Out-of-scope assets" value={s.out_of_scope_assets} tone="bad" />
          <StatCard label="Blocked requests" value={s.out_of_scope_blocked} tone="bad" />
          <StatCard label="Endpoints mapped" value={s.endpoints_total} />
          <StatCard label="Findings" value={s.findings_total} />
          <StatCard label="Confirmed" value={s.findings_confirmed} tone="bad" />
          <StatCard label="Potential" value={s.findings_potential} tone="warn" />
          <StatCard label="False positives" value={s.findings_false_positive} />
          <StatCard label="Scans" value={s.scans_total} />
          <StatCard label="Reports" value={s.reports_total} />
        </div>
      )}

      <Card className="mt-6">
        <h2 className="mb-3 text-sm font-semibold text-white">Scan history</h2>
        {scans.error && <ErrorBox message={scans.error} />}
        {scans.data?.length === 0 && <p className="text-sm text-slate-500">No scans yet.</p>}
        <ul className="divide-ink-700 divide-y">
          {scans.data?.map((scan) => (
            <li key={scan.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
              <span className="font-mono text-slate-400">#{scan.id}</span>
              <span className="font-mono text-slate-200">{scan.scan_type}</span>
              <span className="bg-ink-700 rounded px-2 py-0.5 font-mono text-xs text-slate-300">{scan.status}</span>
              <Link to={`/recon?program=${scan.program_id}`} className="text-accent text-xs hover:underline">
                open
              </Link>
              <span className="ml-auto text-xs text-slate-500">{new Date(scan.created_at).toLocaleString()}</span>
            </li>
          ))}
        </ul>
      </Card>

      <Card className="mt-6">
        <h2 className="mb-3 text-sm font-semibold text-white">Recent activity</h2>
        {audit.error && <ErrorBox message={audit.error} />}
        {audit.data?.length === 0 && <p className="text-sm text-slate-500">No activity yet.</p>}
        <ul className="divide-ink-700 divide-y">
          {audit.data?.map((entry) => (
            <li key={entry.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
              <DecisionBadge decision={entry.decision} />
              <span className="font-mono text-slate-200">{entry.action}</span>
              {entry.target && <span className="truncate text-slate-400">{entry.target}</span>}
              <span className="ml-auto text-xs text-slate-500">{new Date(entry.timestamp).toLocaleString()}</span>
            </li>
          ))}
        </ul>
      </Card>
    </>
  );
}
