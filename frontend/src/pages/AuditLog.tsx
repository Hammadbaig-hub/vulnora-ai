import { Fragment, useState } from "react";
import { api, type AuditEntry, type AuditFilters } from "../api/client";
import { useAsync } from "../api/useAsync";
import { Card, DecisionBadge, ErrorBox, PageTitle, inputClass } from "../components/ui";

const PAGE = 200;
const ACTION_GROUPS = [
  ["", "All actions"],
  ["program.", "Programs"],
  ["scope.", "Scope"],
  ["recon.", "Recon"],
  ["checks.", "Safe checks"],
  ["finding.", "Findings"],
  ["evidence.", "Evidence"],
  ["report.", "Reports"],
  ["ai.", "AI"],
] as const;

export default function AuditLog() {
  const programs = useAsync(api.listPrograms);
  const [filter, setFilter] = useState<"important" | "blocked" | "all">("important");
  const [action, setAction] = useState("");
  const [search, setSearch] = useState("");
  const [programId, setProgramId] = useState<number | undefined>(undefined);
  const [more, setMore] = useState<AuditEntry[]>([]);
  const [expanded, setExpanded] = useState<number | null>(null);

  const filters: AuditFilters = {
    ...(filter === "important" ? { important: true } : filter === "blocked" ? { decision: "blocked" } : {}),
    action: action || undefined,
    search: search.trim() || undefined,
    program_id: programId,
  };
  const audit = useAsync(() => {
    setMore([]);
    return api.audit(PAGE, filters);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filter, action, search, programId]);
  const rows = [...(audit.data ?? []), ...more];
  const [loadingMore, setLoadingMore] = useState(false);

  async function loadMore() {
    setLoadingMore(true);
    try {
      setMore([...more, ...(await api.audit(PAGE, { ...filters, offset: rows.length }))]);
    } finally {
      setLoadingMore(false);
    }
  }

  return (
    <>
      <PageTitle title="Audit Log" subtitle="Every action the platform takes or refuses is recorded here." />
      <div className="mb-3 flex flex-wrap gap-2">
        {(["important", "blocked", "all"] as const).map((f) => (
          <button
            key={f}
            onClick={() => setFilter(f)}
            className={`rounded px-3 py-1 text-xs ${filter === f ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
          >
            {f === "important" ? "Important" : f === "blocked" ? "Blocked only" : "Everything (incl. every allowed request)"}
          </button>
        ))}
      </div>
      <div className="mb-3 flex flex-wrap items-end gap-3">
        <label className="text-xs text-slate-400">
          Area
          <select className={inputClass} value={action} onChange={(e) => setAction(e.target.value)}>
            {ACTION_GROUPS.map(([v, l]) => (
              <option key={v} value={v}>
                {l}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Program
          <select
            className={inputClass}
            value={programId ?? ""}
            onChange={(e) => setProgramId(e.target.value ? Number(e.target.value) : undefined)}
          >
            <option value="">All</option>
            {programs.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Target contains
          <input className={inputClass} value={search} onChange={(e) => setSearch(e.target.value)} />
        </label>
        <a
          href={api.auditExportUrl(filters)}
          className="bg-ink-700 rounded-md px-3 py-2 text-sm text-slate-200 hover:bg-ink-600"
        >
          Export CSV
        </a>
      </div>
      <Card className="overflow-x-auto">
        {audit.error && <ErrorBox message={audit.error} />}
        {rows.length === 0 && !audit.loading && <p className="text-sm text-slate-500">No matching entries.</p>}
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-slate-500 uppercase">
            <tr>
              <th className="pb-2">Time</th>
              <th className="pb-2">Decision</th>
              <th className="pb-2">Actor</th>
              <th className="pb-2">Action</th>
              <th className="pb-2">Target</th>
            </tr>
          </thead>
          <tbody className="divide-ink-700 divide-y font-mono text-xs">
            {rows.map((e) => (
              <Fragment key={e.id}>
                <tr className="hover:bg-ink-800 cursor-pointer" onClick={() => setExpanded(expanded === e.id ? null : e.id)}>
                  <td className="py-2 whitespace-nowrap text-slate-500">{new Date(e.timestamp).toLocaleString()}</td>
                  <td className="py-2">
                    <DecisionBadge decision={e.decision} />
                  </td>
                  <td className="py-2 text-slate-400">{e.actor}</td>
                  <td className="py-2 text-slate-200">{e.action}</td>
                  <td className="py-2 break-all text-slate-400">{e.target ?? "—"}</td>
                </tr>
                {expanded === e.id && (
                  <tr>
                    <td colSpan={5} className="bg-ink-950 p-2">
                      <pre className="whitespace-pre-wrap text-slate-400">
                        {JSON.stringify({ program_id: e.program_id, ...e.details }, null, 2)}
                      </pre>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
        {rows.length > 0 && rows.length % PAGE === 0 && (
          <button onClick={loadMore} disabled={loadingMore} className="text-accent mt-3 text-xs hover:underline">
            {loadingMore ? "Loading…" : "Load more"}
          </button>
        )}
      </Card>
    </>
  );
}
