import { useEffect, useState } from "react";
import { Link, useLocation, useSearchParams } from "react-router";
import { api, type Report, type ReportStatus } from "../api/client";
import { PLATFORM_LABELS } from "../api/labels";
import { useAsync } from "../api/useAsync";
import { Button, Card, ErrorBox, Loading, PageTitle, StatusBadge, inputClass } from "../components/ui";

export default function Reports() {
  const programs = useAsync(api.listPrograms);
  const [params, setParams] = useSearchParams();
  const selected = Number(params.get("id")) || null;
  const [programId, setProgramId] = useState<number | undefined>(undefined);
  const [refresh, setRefresh] = useState(0);
  const reports = useAsync(() => api.listReports({ program_id: programId }), [programId, refresh]);
  const location = useLocation();
  const warnings = (location.state as { warnings?: string[] } | null)?.warnings ?? [];

  return (
    <>
      <PageTitle
        title="Reports"
        subtitle="HackerOne / Bugcrowd style drafts generated from your findings. Review, edit, then paste them into the platform yourself — nothing is submitted automatically."
      />
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <label className="text-xs text-slate-400">
          Program
          <select
            className={inputClass}
            value={programId ?? ""}
            onChange={(e) => setProgramId(e.target.value ? Number(e.target.value) : undefined)}
          >
            <option value="">All programs</option>
            {programs.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
      </div>
      <div className="grid gap-6 xl:grid-cols-[minmax(280px,360px)_1fr]">
        <Card className="max-h-[75vh] overflow-y-auto p-0">
          {reports.error && <ErrorBox message={reports.error} />}
          {reports.data?.length === 0 && (
            <p className="p-4 text-sm text-slate-500">
              No reports yet. Open a finding on the <Link to="/findings" className="text-accent hover:underline">Findings</Link>{" "}
              page and choose “Generate report draft”.
            </p>
          )}
          <ul className="divide-ink-700 divide-y">
            {reports.data?.map((r) => (
              <li key={r.id}>
                <button
                  onClick={() => setParams({ id: String(r.id) })}
                  className={`w-full px-4 py-3 text-left ${r.id === selected ? "bg-ink-700" : "hover:bg-ink-800"}`}
                >
                  <div className="flex items-center gap-2">
                    <StatusBadge status={r.status} />
                    <span className="text-xs text-slate-400">{PLATFORM_LABELS[r.platform] ?? r.platform}</span>
                    <span className="ml-auto font-mono text-[11px] text-slate-500">#{r.id}</span>
                  </div>
                  <div className="mt-1 text-sm text-white">{r.title}</div>
                  <div className="text-[11px] text-slate-500">
                    finding #{r.finding_id} · {new Date(r.updated_at ?? r.created_at).toLocaleString()}
                  </div>
                </button>
              </li>
            ))}
          </ul>
        </Card>
        <div>
          {selected ? (
            <ReportEditor
              key={selected}
              id={selected}
              warnings={warnings}
              onChanged={() => setRefresh((n) => n + 1)}
              onDeleted={() => {
                setParams({});
                setRefresh((n) => n + 1);
              }}
            />
          ) : (
            <Card>
              <p className="text-sm text-slate-500">Select a report to edit or export it.</p>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}

function ReportEditor({
  id,
  warnings,
  onChanged,
  onDeleted,
}: {
  id: number;
  warnings: string[];
  onChanged: () => void;
  onDeleted: () => void;
}) {
  const report = useAsync(() => api.getReport(id), [id]);
  const [title, setTitle] = useState("");
  const [content, setContent] = useState("");
  const [tab, setTab] = useState<"edit" | "preview">("edit");
  const [preview, setPreview] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [saved, setSaved] = useState<string | null>(null);
  const r = report.data;

  useEffect(() => {
    if (r) {
      setTitle(r.title);
      setContent(r.content_markdown);
    }
  }, [r]);

  const dirty = !!r && (title !== r.title || content !== r.content_markdown);

  async function save(extra: { status?: ReportStatus } = {}): Promise<Report | null> {
    setError(null);
    setSaved(null);
    try {
      const updated = await api.updateReport(id, { title, content_markdown: content, ...extra });
      setTitle(updated.title);
      setContent(updated.content_markdown);
      setSaved("Saved" + (updated.content_markdown !== content ? " (sensitive values were redacted)" : ""));
      report.reload();
      onChanged();
      return updated;
    } catch (err) {
      setError((err as Error).message);
      return null;
    }
  }

  async function showPreview() {
    if (dirty && !(await save())) return;
    try {
      const res = await fetch(api.reportPreviewUrl(id));
      if (!res.ok) throw new Error(`Preview failed (${res.status})`);
      setPreview(await res.text());
      setTab("preview");
    } catch (err) {
      setError((err as Error).message);
    }
  }

  if (report.error) return <ErrorBox message={report.error} />;
  if (!r) return <Card><Loading /></Card>;

  return (
    <div className="space-y-4">
      {warnings.length > 0 && (
        <Card className="border-warn/40">
          <h3 className="text-warn text-sm font-semibold">Before you submit</h3>
          <ul className="text-warn mt-2 list-disc space-y-1 pl-5 text-xs">
            {warnings.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        </Card>
      )}
      <Card>
        <div className="flex flex-wrap items-center gap-2 text-xs text-slate-400">
          <StatusBadge status={r.status} />
          <span>{PLATFORM_LABELS[r.platform] ?? r.platform} format</span>
          <Link to={`/findings?id=${r.finding_id}`} className="text-accent hover:underline">
            finding #{r.finding_id}
          </Link>
          <span className="ml-auto">created {new Date(r.created_at).toLocaleString()}</span>
        </div>
        <input
          className={`${inputClass} mt-3 text-base font-semibold`}
          value={title}
          onChange={(e) => setTitle(e.target.value)}
          aria-label="Report title"
        />
        <div className="mt-3 flex gap-2">
          <button
            onClick={() => setTab("edit")}
            className={`rounded px-3 py-1 text-xs ${tab === "edit" ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
          >
            Markdown
          </button>
          <button
            onClick={showPreview}
            className={`rounded px-3 py-1 text-xs ${tab === "preview" ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
          >
            Preview
          </button>
        </div>
        {tab === "edit" ? (
          <textarea
            className={`${inputClass} mt-3 h-[55vh] font-mono text-xs`}
            value={content}
            onChange={(e) => setContent(e.target.value)}
            aria-label="Report markdown"
          />
        ) : (
          // Rendered by the backend with all content escaped; sandboxed without scripts.
          <iframe title="Report preview" sandbox="" srcDoc={preview} className="mt-3 h-[55vh] w-full rounded bg-white" />
        )}
        {error && (
          <div className="mt-3">
            <ErrorBox message={error} />
          </div>
        )}
        {saved && <p className="text-accent mt-2 text-xs">{saved}</p>}
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <Button onClick={() => save()} disabled={!dirty}>
            Save
          </Button>
          {r.status === "draft" && (
            <Button
              tone="secondary"
              onClick={() => {
                if (window.confirm("Approve this report? You confirm you reviewed every section and the finding was reproduced by you."))
                  save({ status: "approved" });
              }}
            >
              Approve
            </Button>
          )}
          {r.status === "approved" && (
            <Button
              tone="secondary"
              onClick={() => {
                if (window.confirm("Mark as submitted? Only after YOU submitted it on the platform.")) save({ status: "submitted" });
              }}
            >
              Mark submitted (by me)
            </Button>
          )}
          {r.status !== "draft" && (
            <Button tone="secondary" onClick={() => save({ status: "draft" })}>
              Back to draft
            </Button>
          )}
          {(["markdown", "html", "pdf"] as const).map((fmt) =>
            r.status === "draft" ? (
              <span
                key={fmt}
                title="Approve the report first"
                className="bg-ink-800 cursor-not-allowed rounded-md px-3 py-1.5 text-sm text-slate-600"
              >
                Download .{fmt === "markdown" ? "md" : fmt}
              </span>
            ) : (
              <a
                key={fmt}
                className="bg-ink-700 rounded-md px-3 py-1.5 text-sm text-slate-200 hover:bg-ink-600"
                href={api.reportExportUrl(id, fmt)}
              >
                Download .{fmt === "markdown" ? "md" : fmt}
              </a>
            ),
          )}
          <button
            className="bg-ink-700 rounded-md px-3 py-1.5 text-sm text-slate-200 hover:bg-ink-600 disabled:cursor-not-allowed disabled:opacity-40"
            disabled={r.status === "draft"}
            title={r.status === "draft" ? "Approve the report first" : ""}
            onClick={() => navigator.clipboard?.writeText(content).then(() => setSaved("Copied to clipboard"))}
          >
            Copy Markdown
          </button>
          <Button
            tone="danger"
            className="ml-auto"
            onClick={async () => {
              if (!window.confirm("Delete this report draft?")) return;
              try {
                await api.deleteReport(id);
                onDeleted();
              } catch (err) {
                setError((err as Error).message);
              }
            }}
          >
            Delete
          </Button>
        </div>
        <p className="mt-2 text-xs text-slate-500">
          Workflow: Draft → Approve (only possible once the finding is confirmed by your own review) → export → submit it
          yourself on the platform → Mark submitted. Exports are disabled while the report is a draft.
        </p>
      </Card>
    </div>
  );
}
