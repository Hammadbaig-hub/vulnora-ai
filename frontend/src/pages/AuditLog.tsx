import { useState } from "react";
import { api } from "../api/client";
import { useAsync } from "../api/useAsync";
import { Card, DecisionBadge, ErrorBox, PageTitle } from "../components/ui";

export default function AuditLog() {
  const [filter, setFilter] = useState<"important" | "blocked" | "all">("important");
  const audit = useAsync(() =>
    api.audit(500, filter === "important" ? { important: true } : filter === "blocked" ? { decision: "blocked" } : {}),
    [filter],
  );

  return (
    <>
      <PageTitle title="Audit Log" subtitle="Every action the platform takes or refuses is recorded here." />
      <div className="mb-3 flex gap-2">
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
      <Card className="overflow-x-auto">
        {audit.error && <ErrorBox message={audit.error} />}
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
            {audit.data?.map((e) => (
              <tr key={e.id}>
                <td className="py-2 whitespace-nowrap text-slate-500">{new Date(e.timestamp).toLocaleString()}</td>
                <td className="py-2">
                  <DecisionBadge decision={e.decision} />
                </td>
                <td className="py-2 text-slate-400">{e.actor}</td>
                <td className="py-2 text-slate-200">{e.action}</td>
                <td className="py-2 break-all text-slate-400">{e.target ?? "—"}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </Card>
    </>
  );
}
