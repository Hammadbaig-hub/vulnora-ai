import { Link } from "react-router";
import { api } from "../api/client";
import { CATEGORY_NAMES, PLATFORM_LABELS, SEVERITIES } from "../api/labels";
import { useAsync } from "../api/useAsync";
import {
  Card,
  DecisionBadge,
  ErrorBox,
  Loading,
  PageTitle,
  ProgressBar,
  SeverityBadge,
  StatCard,
  StatusBadge,
} from "../components/ui";

const SEVERITY_BAR: Record<string, string> = {
  critical: "bg-danger",
  high: "bg-danger/70",
  medium: "bg-warn",
  low: "bg-sky-400",
  info: "bg-slate-500",
};

export default function Dashboard() {
  const dash = useAsync(() => api.dashboard(14));
  const audit = useAsync(() => api.audit(10, { important: true }));
  const scans = useAsync(() => api.listScans(undefined, 6));
  const d = dash.data;
  const s = d?.stats;
  const maxSeverity = Math.max(1, ...Object.values(d?.findings_by_severity ?? {}));
  const maxDay = Math.max(1, ...(d?.activity ?? []).map((a) => a.actions + a.blocked));
  const categories = Object.entries(d?.findings_by_category ?? {}).sort((a, b) => b[1] - a[1]).slice(0, 6);

  return (
    <>
      <PageTitle title="Dashboard" subtitle="Live numbers from the local database." />
      {dash.error && <ErrorBox message={dash.error} />}
      {dash.loading && !d && <Loading />}
      {d?.emergency_stop && (
        <div className="border-danger bg-danger/10 text-danger mb-4 rounded-md border px-4 py-3 text-sm font-semibold">
          Emergency stop is active: all testing traffic is blocked.
        </div>
      )}

      {d?.latest_analysis && (
        <Card className="mb-4">
          <div className="flex flex-wrap items-center justify-between gap-2 text-sm">
            <span className="text-white">
              Latest analysis #{d.latest_analysis.id} · <span className="font-mono">{d.latest_analysis.status}</span>{" "}
              · modules {d.latest_analysis.modules_completed}/{d.latest_analysis.modules_total}
            </span>
            <Link to="/analysis" className="text-accent text-xs hover:underline">
              Open analysis
            </Link>
          </div>
          <div className="mt-2">
            <ProgressBar value={d.latest_analysis.progress} />
          </div>
          {d.latest_analysis.summary && <p className="mt-2 text-xs text-slate-400">{d.latest_analysis.summary}</p>}
        </Card>
      )}

      {s && d && (
        <div className="grid grid-cols-2 gap-3 lg:grid-cols-4">
          <StatCard label="Programs (active)" value={`${s.programs} (${s.active_programs})`} />
          <StatCard label="In-scope assets" value={s.in_scope_assets} tone="good" />
          <StatCard label="Imported assets" value={s.imported_assets} />
          <StatCard label="Live in-scope hosts" value={s.live_assets} tone="good" />
          <StatCard label="Endpoints mapped" value={s.endpoints_total} />
          <StatCard label="Findings" value={s.findings_total} />
          <StatCard label="New / needs review" value={`${s.findings_new} / ${s.findings_needs_review}`} />
          <StatCard label="Potential" value={s.findings_potential} tone="warn" />
          <StatCard label="Confirmed (human)" value={s.findings_confirmed} tone="bad" />
          <StatCard label="False positives" value={s.findings_false_positive} />
          <StatCard label="Out-of-scope assets" value={s.out_of_scope_assets} tone="bad" />
          <StatCard label="Blocked requests" value={s.out_of_scope_blocked} tone="bad" />
          <StatCard label="Scans (active)" value={`${s.scans_total} (${d.active_scans})`} />
          <StatCard label="Reports" value={s.reports_total} />
          <StatCard label="Unknown assets (rejected)" value={s.unknown_assets ?? 0} tone="warn" />
          <StatCard label="Total URLs" value={s.total_urls ?? 0} />
          <StatCard label="Classified endpoints" value={s.classified_endpoints ?? 0} />
          <StatCard label="Analysis runs" value={s.analysis_runs ?? 0} />
          <StatCard label="Verified in local lab" value={s.findings_verified_lab ?? 0} tone="bad" />
          <StatCard label="Review required" value={s.findings_review_required ?? 0} tone="warn" />
          <StatCard label="Hypotheses" value={s.findings_hypothesis ?? 0} />
          <StatCard label="Informational" value={s.findings_informational ?? 0} />
        </div>
      )}

      {d && (
        <div className="mt-6 grid gap-6 lg:grid-cols-3">
          <Card>
            <h2 className="mb-3 text-sm font-semibold text-white">Open findings by severity</h2>
            <div className="space-y-2">
              {SEVERITIES.map((sev) => {
                const n = d.findings_by_severity[sev] ?? 0;
                return (
                  <div key={sev} className="flex items-center gap-2 text-xs">
                    <span className="w-16 text-slate-400">{sev}</span>
                    <div className="bg-ink-700 h-2 flex-1 overflow-hidden rounded">
                      <div className={`h-full ${SEVERITY_BAR[sev]}`} style={{ width: `${(n / maxSeverity) * 100}%` }} />
                    </div>
                    <span className="w-6 text-right font-mono text-slate-300">{n}</span>
                  </div>
                );
              })}
            </div>
            <div className="mt-4 flex flex-wrap gap-2">
              {Object.entries(d.findings_by_status).map(([st, n]) => (
                <Link key={st} to="/findings" className="flex items-center gap-1 text-xs text-slate-400">
                  <StatusBadge status={st} /> {n}
                </Link>
              ))}
            </div>
          </Card>

          <Card>
            <h2 className="mb-3 text-sm font-semibold text-white">Activity · last 14 days</h2>
            <div className="flex h-28 items-end gap-1" role="img" aria-label="Audit log activity per day">
              {d.activity.map((day) => (
                <div
                  key={day.date}
                  className="flex h-full flex-1 flex-col justify-end"
                  title={`${day.date}: ${day.actions} actions, ${day.requests} allowed requests, ${day.blocked} blocked`}
                >
                  <div className="bg-danger" style={{ height: `${(day.blocked / maxDay) * 100}%` }} />
                  <div className="bg-accent/70" style={{ height: `${((day.actions - Math.min(day.actions, day.blocked)) / maxDay) * 100}%`, minHeight: day.actions ? 2 : 0 }} />
                </div>
              ))}
            </div>
            <div className="mt-2 flex justify-between font-mono text-[10px] text-slate-500">
              <span>{d.activity[0]?.date}</span>
              <span>{d.activity[d.activity.length - 1]?.date}</span>
            </div>
            <p className="mt-2 text-xs text-slate-500">
              <span className="text-accent">■</span> actions <span className="text-danger ml-2">■</span> blocked ·{" "}
              {d.activity.reduce((a, b) => a + b.requests, 0)} scope-approved requests sent
            </p>
          </Card>

          <Card>
            <h2 className="mb-3 text-sm font-semibold text-white">Top categories</h2>
            {categories.length === 0 && <p className="text-sm text-slate-500">No findings yet.</p>}
            <ul className="space-y-1 text-sm">
              {categories.map(([c, n]) => (
                <li key={c} className="flex justify-between text-slate-300">
                  <span>{CATEGORY_NAMES[c] ?? c}</span>
                  <span className="font-mono text-slate-400">{n}</span>
                </li>
              ))}
            </ul>
            <h3 className="mt-4 mb-1 text-xs text-slate-500 uppercase">Reports</h3>
            <div className="flex flex-wrap gap-2 text-xs text-slate-400">
              {Object.keys(d.reports_by_status).length === 0 && <span>none yet</span>}
              {Object.entries(d.reports_by_status).map(([st, n]) => (
                <span key={st} className="flex items-center gap-1">
                  <StatusBadge status={st} /> {n}
                </span>
              ))}
            </div>
          </Card>
        </div>
      )}

      {d && (
        <div className="mt-6 grid gap-6 lg:grid-cols-2">
          <Card className="overflow-x-auto">
            <h2 className="mb-3 text-sm font-semibold text-white">Programs</h2>
            {d.programs.length === 0 && (
              <p className="text-sm text-slate-500">
                No programs yet. <Link to="/programs" className="text-accent hover:underline">Add one</Link>.
              </p>
            )}
            {d.programs.length > 0 && (
              <table className="w-full text-left text-sm">
                <thead className="text-xs text-slate-500 uppercase">
                  <tr>
                    <th className="pb-2">Name</th>
                    <th className="pb-2">Platform</th>
                    <th className="pb-2 text-right">In-scope assets</th>
                    <th className="pb-2 text-right">Open findings</th>
                  </tr>
                </thead>
                <tbody className="divide-ink-700 divide-y">
                  {d.programs.map((p) => (
                    <tr key={p.id}>
                      <td className="py-2">
                        <Link to={`/findings?program=${p.id}`} className="hover:text-accent text-white">
                          {p.name}
                        </Link>
                        {!p.is_active && <span className="ml-2 text-xs text-slate-500">(inactive)</span>}
                      </td>
                      <td className="py-2 text-slate-400">{PLATFORM_LABELS[p.platform] ?? p.platform}</td>
                      <td className="py-2 text-right font-mono text-slate-300">{p.in_scope_assets}</td>
                      <td className="py-2 text-right font-mono text-slate-300">
                        {p.open_findings}/{p.findings}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </Card>

          <Card>
            <h2 className="mb-3 text-sm font-semibold text-white">Recent findings</h2>
            {d.recent_findings.length === 0 && <p className="text-sm text-slate-500">No findings yet.</p>}
            <ul className="divide-ink-700 divide-y">
              {d.recent_findings.map((f) => (
                <li key={f.id} className="flex items-center gap-2 py-2 text-sm">
                  <SeverityBadge severity={f.severity} />
                  <Link to={`/findings?id=${f.id}`} className="hover:text-accent truncate text-slate-200">
                    {f.title}
                  </Link>
                  <span className="ml-auto">
                    <StatusBadge status={f.status} />
                  </span>
                </li>
              ))}
            </ul>
          </Card>
        </div>
      )}

      {d && (
        <Card className="mt-6">
          <div className="mb-3 flex items-center gap-3">
            <h2 className="text-sm font-semibold text-white">Recent scope decisions</h2>
            <span className={`text-xs ${d.network_features ? "text-warn" : "text-slate-500"}`}>
              network features {d.network_features ? "enabled" : "disabled"}
            </span>
          </div>
          {d.recent_scope_decisions.length === 0 && <p className="text-sm text-slate-500">No scope decisions yet.</p>}
          <ul className="divide-ink-700 divide-y">
            {d.recent_scope_decisions.map((e) => (
              <li key={e.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                <DecisionBadge decision={e.decision} />
                <span className="font-mono text-xs text-slate-400">{e.action === "scope.test" ? "manual test" : e.actor}</span>
                <span className="max-w-[50%] truncate font-mono text-xs text-slate-200">{e.target}</span>
                <span className="truncate text-xs text-slate-500">{String(e.details.reason ?? "")}</span>
                <span className="ml-auto text-xs text-slate-500">{new Date(e.timestamp).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        </Card>
      )}

      <div className="mt-6 grid gap-6 lg:grid-cols-2">
        <Card>
          <h2 className="mb-3 text-sm font-semibold text-white">Scan history</h2>
          {scans.error && <ErrorBox message={scans.error} />}
          {scans.data?.length === 0 && <p className="text-sm text-slate-500">No scans yet.</p>}
          <ul className="divide-ink-700 divide-y">
            {scans.data?.map((scan) => (
              <li key={scan.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                <span className="font-mono text-slate-400">#{scan.id}</span>
                <span className="font-mono text-slate-200">{scan.scan_type === "safe_checks" ? "safe checks" : scan.scan_type}</span>
                <span className="bg-ink-700 rounded px-2 py-0.5 font-mono text-xs text-slate-300">{scan.status}</span>
                <Link to={`/recon?program=${scan.program_id}`} className="text-accent text-xs hover:underline">
                  open
                </Link>
                <span className="ml-auto text-xs text-slate-500">{new Date(scan.created_at).toLocaleString()}</span>
              </li>
            ))}
          </ul>
        </Card>

        <Card>
          <h2 className="mb-3 text-sm font-semibold text-white">Recent activity</h2>
          {audit.error && <ErrorBox message={audit.error} />}
          {audit.data?.length === 0 && <p className="text-sm text-slate-500">No activity yet.</p>}
          <ul className="divide-ink-700 divide-y">
            {audit.data?.map((entry) => (
              <li key={entry.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
                <DecisionBadge decision={entry.decision} />
                <span className="font-mono text-slate-200">{entry.action}</span>
                {entry.target && <span className="max-w-[40%] truncate text-slate-400">{entry.target}</span>}
                <span className="ml-auto text-xs text-slate-500">{new Date(entry.timestamp).toLocaleString()}</span>
              </li>
            ))}
          </ul>
          <Link to="/audit" className="text-accent mt-2 inline-block text-xs hover:underline">
            Full audit log
          </Link>
        </Card>
      </div>
    </>
  );
}
