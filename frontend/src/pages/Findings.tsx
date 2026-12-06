import { useEffect, useState, type FormEvent } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import {
  api,
  type EvidenceCreate,
  type Evidence,
  type Finding,
  type FindingDetail,
  type FindingStatus,
  type Program,
  type ReportPlatform,
  type ReviewResult,
  type Severity,
} from "../api/client";
import { CATEGORY_NAMES, FINDING_STATUSES, SEVERITIES, STATUS_LABELS, VERDICT_LABELS, formatBytes, CLASSIFICATIONS, CLASSIFICATION_HELP, CLASSIFICATION_LABELS } from "../api/labels";
import { useAsync } from "../api/useAsync";
import { Button, Card, ErrorBox, Loading, PageTitle, ScopeBadge, SeverityBadge, StatusBadge, inputClass, ClassificationBadge } from "../components/ui";

const MAX_UPLOAD = 8 * 1024 * 1024;

export default function Findings() {
  const programs = useAsync(api.listPrograms);
  const [params, setParams] = useSearchParams();
  const selected = Number(params.get("id")) || null;
  const programFilter = Number(params.get("program")) || undefined;
  const [status, setStatus] = useState("");
  const [severity, setSeverity] = useState("");
  const [classification, setClassification] = useState(params.get("classification") ?? "");
  const [search, setSearch] = useState("");
  const [creating, setCreating] = useState(false);
  const [importing, setImporting] = useState(false);
  const [refresh, setRefresh] = useState(0);

  const list = useAsync(
    () =>
      api.listFindings({ program_id: programFilter, status, severity, classification, search: search.trim(), limit: 200 }),
    [programFilter, status, severity, classification, search, refresh],
  );

  function select(id: number | null) {
    const next = new URLSearchParams(params);
    if (id) next.set("id", String(id));
    else next.delete("id");
    setParams(next);
  }

  function setProgram(value: string) {
    const next = new URLSearchParams(params);
    if (value) next.set("program", value);
    else next.delete("program");
    next.delete("id");
    setParams(next);
  }

  return (
    <>
      <PageTitle
        title="Findings"
        subtitle="Potential and confirmed issues with redacted evidence. Only you can confirm a finding; nothing is submitted automatically."
      />
      <div className="mb-4 flex flex-wrap items-end gap-3">
        <label className="text-xs text-slate-400">
          Program
          <select className={inputClass} value={programFilter ?? ""} onChange={(e) => setProgram(e.target.value)}>
            <option value="">All programs</option>
            {programs.data?.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Status
          <select className={inputClass} value={status} onChange={(e) => setStatus(e.target.value)}>
            <option value="">Any</option>
            {FINDING_STATUSES.map((s) => (
              <option key={s} value={s}>
                {STATUS_LABELS[s]}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Severity
          <select className={inputClass} value={severity} onChange={(e) => setSeverity(e.target.value)}>
            <option value="">Any</option>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Evidence
          <select
            aria-label="Classification"
            className={inputClass}
            value={classification}
            onChange={(e) => setClassification(e.target.value)}
          >
            <option value="">Any</option>
            {CLASSIFICATIONS.map((c) => (
              <option key={c} value={c}>
                {CLASSIFICATION_LABELS[c]}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Search
          <input
            className={inputClass}
            placeholder="title or URL"
            value={search}
            onChange={(e) => setSearch(e.target.value)}
          />
        </label>
        <Button onClick={() => setCreating((v) => !v)} disabled={!programs.data?.length}>
          {creating ? "Close" : "New finding"}
        </Button>
        <Button tone="secondary" onClick={() => setImporting((v) => !v)} disabled={!programs.data?.length}>
          {importing ? "Close import" : "Import findings"}
        </Button>
      </div>

      {programs.data?.length === 0 && (
        <Card>
          <p className="text-sm text-slate-400">
            Add a <Link to="/programs" className="text-accent hover:underline">program</Link> and its scope first.
          </p>
        </Card>
      )}
      {importing && programs.data && (
        <ImportFindings
          programs={programs.data}
          defaultProgram={programFilter}
          onDone={() => setRefresh((n) => n + 1)}
        />
      )}
      {creating && programs.data && (
        <NewFinding
          programs={programs.data}
          defaultProgram={programFilter}
          onCreated={(id) => {
            setCreating(false);
            setRefresh((n) => n + 1);
            select(id);
          }}
        />
      )}

      <div className="grid gap-6 xl:grid-cols-[minmax(320px,420px)_1fr]">
        <Card className="max-h-[75vh] overflow-y-auto p-0">
          {list.error && <ErrorBox message={list.error} />}
          {list.loading && !list.data && <div className="p-4"><Loading /></div>}
          {list.data && (
            <div className="border-ink-700 border-b px-4 py-2 text-xs text-slate-500">{list.data.total} finding(s)</div>
          )}
          {list.data?.items.length === 0 && (
            <p className="p-4 text-sm text-slate-500">
              No findings yet. Run safe checks from <Link to="/recon" className="text-accent hover:underline">Reconnaissance</Link>,
              turn an AI hypothesis into a finding, or add one manually.
            </p>
          )}
          <ul className="divide-ink-700 divide-y">
            {list.data?.items.map((f) => (
              <FindingRow key={f.id} f={f} active={f.id === selected} onClick={() => select(f.id)} />
            ))}
          </ul>
        </Card>
        <div>
          {selected ? (
            <FindingView
              key={selected}
              id={selected}
              programs={programs.data ?? []}
              onChanged={() => setRefresh((n) => n + 1)}
              onDeleted={() => {
                select(null);
                setRefresh((n) => n + 1);
              }}
            />
          ) : (
            <Card>
              <p className="text-sm text-slate-500">Select a finding to see its evidence and actions.</p>
            </Card>
          )}
        </div>
      </div>
    </>
  );
}

function FindingRow({ f, active, onClick }: { f: Finding; active: boolean; onClick: () => void }) {
  return (
    <li>
      <button
        onClick={onClick}
        className={`w-full px-4 py-3 text-left transition ${active ? "bg-ink-700" : "hover:bg-ink-800"}`}
      >
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={f.severity} />
          <StatusBadge status={f.status} />
          <ClassificationBadge value={f.classification} />
          {f.scope_status === "out_of_scope" && <ScopeBadge status={f.scope_status} reason={f.scope_reason} />}
          <span className="ml-auto font-mono text-[11px] text-slate-500">
            #{f.id} · {Math.round(f.confidence * 100)}%
          </span>
        </div>
        <div className="mt-1 text-sm text-white">{f.title}</div>
        <div className="mt-0.5 truncate font-mono text-[11px] text-slate-500">{f.affected_url}</div>
        <div className="mt-0.5 text-[11px] text-slate-500">
          {CATEGORY_NAMES[f.category] ?? f.category} · {f.source.replace("_", " ")} · {f.evidence_count} evidence
        </div>
      </button>
    </li>
  );
}

function ImportFindings({
  programs,
  defaultProgram,
  onDone,
}: {
  programs: Program[];
  defaultProgram?: number;
  onDone: () => void;
}) {
  const [programId, setProgramId] = useState(defaultProgram ?? programs[0]?.id);
  const [format, setFormat] = useState<"json" | "csv">("json");
  const [content, setContent] = useState("");
  const [result, setResult] = useState<{ created: number[]; errors: string[] } | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.importFindings(programId!, format, content));
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="mb-1 text-sm font-semibold text-white">Import findings</h2>
      <p className="mb-3 text-xs text-slate-500">
        JSON list (or {"{"}"findings": [...]{"}"}) or CSV with columns title, category, severity, affected_url, description,
        steps_to_reproduce, impact, remediation, references. Every row is validated and scope-checked; imported findings
        start as “New”.
      </p>
      <form onSubmit={submit} className="space-y-2">
        <div className="flex flex-wrap gap-3">
          <select className={`${inputClass} w-auto`} value={programId} onChange={(e) => setProgramId(Number(e.target.value))} aria-label="Import program">
            {programs.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
          <select className={`${inputClass} w-auto`} value={format} onChange={(e) => setFormat(e.target.value as "json" | "csv")} aria-label="Import format">
            <option value="json">JSON</option>
            <option value="csv">CSV</option>
          </select>
          <input
            type="file"
            accept=".json,.csv"
            className="text-xs text-slate-300"
            aria-label="Findings file"
            onChange={async (e) => {
              const file = e.target.files?.[0];
              if (file) {
                setContent(await file.text());
                if (file.name.endsWith(".csv")) setFormat("csv");
              }
            }}
          />
        </div>
        <textarea
          className={`${inputClass} h-28 font-mono text-xs`}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          placeholder='[{"title": "IDOR on orders", "category": "idor", "severity": "high", "affected_url": "https://app.example.com/orders/1"}]'
          aria-label="Findings data"
          required
        />
        {error && <ErrorBox message={error} />}
        {result && (
          <div className="text-sm text-slate-300">
            Imported {result.created.length} finding(s).
            {result.errors.length > 0 && (
              <ul className="text-warn mt-1 list-disc pl-5 text-xs">
                {result.errors.map((er, i) => (
                  <li key={i}>{er}</li>
                ))}
              </ul>
            )}
          </div>
        )}
        <Button type="submit" disabled={busy}>
          {busy ? "Importing…" : "Import"}
        </Button>
      </form>
    </Card>
  );
}

function NewFinding({
  programs,
  defaultProgram,
  onCreated,
}: {
  programs: Program[];
  defaultProgram?: number;
  onCreated: (id: number) => void;
}) {
  const [programId, setProgramId] = useState(defaultProgram ?? programs[0]?.id);
  const [form, setForm] = useState({
    title: "",
    category: "xss",
    severity: "medium" as Severity,
    affected_url: "",
    description: "",
    steps_to_reproduce: "",
    impact: "",
    references: "",
  });
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });

  async function submit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setError(null);
    try {
      const created = await api.createFinding(programId!, form);
      onCreated(created.id);
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className="mb-6">
      <h2 className="mb-3 text-sm font-semibold text-white">New finding</h2>
      <form onSubmit={submit} className="grid gap-3 md:grid-cols-2">
        <label className="text-xs text-slate-400">
          Program
          <select className={inputClass} value={programId} onChange={(e) => setProgramId(Number(e.target.value))}>
            {programs.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Affected URL (must be in scope)
          <input className={inputClass} required value={form.affected_url} onChange={set("affected_url")} />
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">
          Title
          <input className={inputClass} required minLength={3} value={form.title} onChange={set("title")} />
        </label>
        <label className="text-xs text-slate-400">
          Category
          <select className={inputClass} value={form.category} onChange={set("category")}>
            {Object.entries(CATEGORY_NAMES).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Severity
          <select className={inputClass} value={form.severity} onChange={set("severity")}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">
          Description
          <textarea className={`${inputClass} h-20`} value={form.description} onChange={set("description")} />
        </label>
        <label className="text-xs text-slate-400">
          Steps to reproduce (one per line)
          <textarea className={`${inputClass} h-24`} value={form.steps_to_reproduce} onChange={set("steps_to_reproduce")} />
        </label>
        <label className="text-xs text-slate-400">
          Impact
          <textarea className={`${inputClass} h-24`} value={form.impact} onChange={set("impact")} />
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">
          References (one per line)
          <textarea className={`${inputClass} h-16`} value={form.references} onChange={set("references")} />
        </label>
        {error && (
          <div className="md:col-span-2">
            <ErrorBox message={error} />
          </div>
        )}
        <div className="md:col-span-2">
          <Button type="submit" disabled={saving}>
            {saving ? "Saving…" : "Create finding"}
          </Button>
          <span className="ml-3 text-xs text-slate-500">Secrets in the text are redacted before saving.</span>
        </div>
      </form>
    </Card>
  );
}

function FindingView({
  id,
  programs,
  onChanged,
  onDeleted,
}: {
  id: number;
  programs: Program[];
  onChanged: () => void;
  onDeleted: () => void;
}) {
  const finding = useAsync(() => api.getFinding(id), [id]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState<string | null>(null);
  const [editing, setEditing] = useState(false);
  const [review, setReview] = useState<ReviewResult | null>(null);
  const [useAi, setUseAi] = useState(true);
  const [platform, setPlatform] = useState<ReportPlatform | "">("");
  const navigate = useNavigate();
  const f = finding.data;
  const program = programs.find((p) => p.id === f?.program_id);

  async function run(label: string, action: () => Promise<unknown>) {
    setBusy(label);
    setError(null);
    try {
      await action();
      finding.reload();
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(null);
    }
  }

  const setStatus = (status: FindingStatus, extra: { duplicate_of_id?: number } = {}) =>
    run(status, () => api.updateFinding(id, { status, ...extra }));

  if (finding.error) return <ErrorBox message={finding.error} />;
  if (!f) return <Card><Loading /></Card>;
  const storedReview = review ?? (f.details.review ? { ...f.details.review, notes: f.details.review.notes ?? [] } : null);

  return (
    <div className="space-y-4">
      <Card>
        <div className="flex flex-wrap items-center gap-2">
          <SeverityBadge severity={f.severity} />
          <StatusBadge status={f.status} />
          <ClassificationBadge value={f.classification} />
          <ScopeBadge status={f.scope_status} reason={f.scope_reason} />
          <span className="text-xs text-slate-400">{CATEGORY_NAMES[f.category] ?? f.category}</span>
          {f.cwe && <span className="font-mono text-xs text-slate-500">{f.cwe}</span>}
          <span className="ml-auto font-mono text-xs text-slate-500" title="Confidence that this is a real, valid issue">
            confidence {Math.round(f.confidence * 100)}%
          </span>
        </div>
        <h2 className="mt-2 text-lg font-semibold text-white">{f.title}</h2>
        <p className="mt-1 font-mono text-xs break-all text-slate-400">{f.affected_url}</p>
        {f.classification && (
          <p className="mt-1 text-xs text-slate-400">
            Evidence: {CLASSIFICATION_LABELS[f.classification]}: {CLASSIFICATION_HELP[f.classification]}
          </p>
        )}
        {(f.fp_warnings?.length ?? 0) > 0 && (
          <ul className="text-warn mt-2 list-disc pl-5 text-xs">
            {f.fp_warnings!.map((w, i) => (
              <li key={i}>{w}</li>
            ))}
          </ul>
        )}
        {(f.evidence_refs?.length ?? 0) > 0 && (
          <p className="mt-1 font-mono text-[11px] text-slate-500">evidence refs: {f.evidence_refs!.join(", ")}</p>
        )}
        <p className="mt-1 text-xs text-slate-500">
          #{f.id} · {program?.name ?? `program ${f.program_id}`} · source {f.source.replace("_", " ")}
          {f.check_id && ` (${f.check_id})`} · created {new Date(f.created_at).toLocaleString()}
          {f.duplicate_of_id && (
            <>
              {" "}· duplicate of{" "}
              <Link to={`/findings?id=${f.duplicate_of_id}`} className="text-accent hover:underline">
                #{f.duplicate_of_id}
              </Link>
            </>
          )}
        </p>
        {f.similar.length > 0 && f.status !== "duplicate" && (
          <p className="text-warn mt-2 text-xs">
            Possible duplicate of{" "}
            {f.similar.map((s) => (
              <Link key={s} to={`/findings?id=${s}`} className="mr-1 underline">
                #{s}
              </Link>
            ))}
          </p>
        )}

        <div className="mt-4 flex flex-wrap gap-2">
          {!["confirmed", "submitted", "resolved"].includes(f.status) && (
            <Button
              onClick={() => {
                if (window.confirm("Confirm this finding? Only do this after you reproduced it yourself (evidence required)."))
                  setStatus("confirmed");
              }}
              disabled={!!busy}
              tone="secondary"
            >
              Confirm (human review)
            </Button>
          )}
          {["new", "potential"].includes(f.status) && (
            <Button onClick={() => setStatus("needs_review")} disabled={!!busy} tone="secondary">
              Needs review
            </Button>
          )}
          {f.status !== "false_positive" && !["submitted", "resolved"].includes(f.status) && (
            <Button onClick={() => setStatus("false_positive")} disabled={!!busy} tone="secondary">
              False positive
            </Button>
          )}
          {["false_positive", "duplicate"].includes(f.status) && (
            <Button onClick={() => setStatus("needs_review")} disabled={!!busy} tone="secondary">
              Re-open
            </Button>
          )}
          {f.status === "confirmed" && (
            <Button onClick={() => setStatus("submitted")} disabled={!!busy} tone="secondary">
              Mark submitted
            </Button>
          )}
          {["confirmed", "submitted"].includes(f.status) && (
            <Button onClick={() => setStatus("resolved")} disabled={!!busy} tone="secondary">
              Mark resolved
            </Button>
          )}
          {f.similar.length > 0 && f.status !== "duplicate" && (
            <Button onClick={() => setStatus("duplicate", { duplicate_of_id: f.similar[0] })} disabled={!!busy} tone="secondary">
              Duplicate of #{f.similar[0]}
            </Button>
          )}
          <Button onClick={() => setEditing((v) => !v)} tone="secondary">
            {editing ? "Cancel edit" : "Edit"}
          </Button>
          <Button
            tone="danger"
            disabled={!!busy}
            onClick={() => {
              if (!window.confirm(`Delete finding #${f.id} and its evidence? This cannot be undone.`)) return;
              run("delete", () => api.deleteFinding(f.id).then(onDeleted));
            }}
          >
            Delete
          </Button>
        </div>
        {error && (
          <div className="mt-3">
            <ErrorBox message={error} />
          </div>
        )}
      </Card>

      {editing ? (
        <EditFinding
          f={f}
          onSaved={() => {
            setEditing(false);
            finding.reload();
            onChanged();
          }}
        />
      ) : (
        <Card className="space-y-3 text-sm">
          <Section title="Description" text={f.description} />
          <Section title="Steps to reproduce" text={f.steps_to_reproduce} />
          <Section title="Impact" text={f.impact} />
          <Section title="Remediation" text={f.remediation} />
          <Section title="References" text={f.references} />
          {f.details.hypothesis && (
            <div className="border-warn/40 bg-warn/5 rounded-md border p-2 text-xs">
              <div className="text-warn font-semibold">Unverified AI hypothesis</div>
              <ul className="mt-1 list-disc space-y-0.5 pl-5 text-slate-300">
                {f.details.hypothesis.fp_warnings.map((w, i) => (
                  <li key={i}>{w}</li>
                ))}
              </ul>
              <div className="mt-1 text-slate-500">Evidence references: {f.details.hypothesis.evidence_refs.join(" · ")}</div>
            </div>
          )}
        </Card>
      )}

      <Card>
        <div className="flex flex-wrap items-center gap-3">
          <h3 className="text-sm font-semibold text-white">False-positive review</h3>
          <label className="flex items-center gap-1 text-xs text-slate-400">
            <input type="checkbox" checked={useAi} onChange={(e) => setUseAi(e.target.checked)} /> use AI model (if
            configured)
          </label>
          <Button
            tone="secondary"
            disabled={!!busy}
            onClick={() => run("review", async () => setReview(await api.reviewFinding(f.id, useAi)))}
          >
            {busy === "review" ? "Reviewing…" : "Run review"}
          </Button>
          {f.source === "safe_check" && (
            <Button
              tone="secondary"
              disabled={!!busy}
              onClick={() => {
                if (!window.confirm("Re-run the safe check against this in-scope URL? A few read-only requests are sent.")) return;
                run("recheck", () => api.recheckFinding(f.id));
              }}
            >
              {busy === "recheck" ? "Re-checking…" : "Re-check now"}
            </Button>
          )}
        </div>
        <p className="mt-1 text-xs text-slate-500">The review never changes the status; it scores the evidence and spots duplicates.</p>
        {f.details.recheck && (
          <p className={`mt-2 text-xs ${f.details.recheck.reproduced ? "text-accent" : "text-warn"}`}>
            Last re-check {new Date(f.details.recheck.at).toLocaleString()}:{" "}
            {f.details.recheck.reproduced ? "reproduced" : "NOT reproduced"} ({f.details.recheck.requests} requests)
          </p>
        )}
        {storedReview && (
          <div className="mt-3 text-sm">
            <div className="flex flex-wrap items-center gap-2">
              <span className="font-semibold text-white">{VERDICT_LABELS[storedReview.verdict] ?? storedReview.verdict}</span>
              <span className="font-mono text-xs text-slate-400">{Math.round(storedReview.confidence * 100)}%</span>
              <span className="font-mono text-xs text-slate-500">{storedReview.engine}</span>
            </div>
            <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-300">
              {storedReview.reasons.map((r, i) => (
                <li key={i}>{r}</li>
              ))}
            </ul>
            {storedReview.notes.length > 0 && (
              <ul className="text-warn mt-2 list-disc space-y-1 pl-5 text-xs">
                {storedReview.notes.map((n, i) => (
                  <li key={i}>{n}</li>
                ))}
              </ul>
            )}
          </div>
        )}
      </Card>

      <EvidencePanel finding={f} onChanged={() => { finding.reload(); onChanged(); }} />

      <Card>
        <h3 className="mb-2 text-sm font-semibold text-white">Report</h3>
        <div className="flex flex-wrap items-center gap-3">
          <select
            className={`${inputClass} max-w-xs`}
            value={platform}
            onChange={(e) => setPlatform(e.target.value as ReportPlatform | "")}
            aria-label="Report platform"
          >
            <option value="">Program default ({program?.platform ?? "?"})</option>
            <option value="hackerone">HackerOne</option>
            <option value="bugcrowd">Bugcrowd</option>
            <option value="generic">Generic</option>
          </select>
          <Button
            disabled={!!busy || f.status === "false_positive" || f.status === "duplicate"}
            onClick={() =>
              run("report", async () => {
                const r = await api.generateReport(f.id, platform || undefined);
                navigate(`/reports?id=${r.id}`, { state: { warnings: r.warnings } });
              })
            }
          >
            Generate report draft
          </Button>
        </div>
        <p className="mt-2 text-xs text-slate-500">Drafts are for you to review and paste into the platform yourself.</p>
      </Card>
    </div>
  );
}

function Section({ title, text }: { title: string; text: string | null }) {
  return (
    <div>
      <div className="text-xs tracking-wide text-slate-500 uppercase">{title}</div>
      <p className={`mt-1 whitespace-pre-wrap ${text ? "text-slate-200" : "text-slate-600 italic"}`}>{text || "not set"}</p>
    </div>
  );
}

function EditFinding({ f, onSaved }: { f: FindingDetail; onSaved: () => void }) {
  const [form, setForm] = useState({
    title: f.title,
    category: f.category,
    severity: f.severity,
    affected_url: f.affected_url ?? "",
    description: f.description ?? "",
    steps_to_reproduce: f.steps_to_reproduce ?? "",
    impact: f.impact ?? "",
    remediation: f.remediation ?? "",
    references: f.references ?? "",
  });
  const [error, setError] = useState<string | null>(null);
  const set = (k: keyof typeof form) => (e: { target: { value: string } }) => setForm({ ...form, [k]: e.target.value });

  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.updateFinding(f.id, form);
      onSaved();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <form onSubmit={save} className="grid gap-3 md:grid-cols-2">
        <label className="text-xs text-slate-400 md:col-span-2">
          Title
          <input className={inputClass} value={form.title} onChange={set("title")} required minLength={3} />
        </label>
        <label className="text-xs text-slate-400">
          Category
          <select className={inputClass} value={form.category} onChange={set("category")}>
            {Object.entries(CATEGORY_NAMES).map(([k, v]) => (
              <option key={k} value={k}>
                {v}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Severity
          <select className={inputClass} value={form.severity} onChange={set("severity")}>
            {SEVERITIES.map((s) => (
              <option key={s} value={s}>
                {s}
              </option>
            ))}
          </select>
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">
          Affected URL
          <input className={inputClass} value={form.affected_url} onChange={set("affected_url")} />
        </label>
        {(["description", "steps_to_reproduce", "impact", "remediation", "references"] as const).map((k) => (
          <label key={k} className="text-xs text-slate-400">
            {k.split("_").join(" ")}
            <textarea className={`${inputClass} h-28`} value={form[k]} onChange={set(k)} />
          </label>
        ))}
        {error && (
          <div className="md:col-span-2">
            <ErrorBox message={error} />
          </div>
        )}
        <div className="md:col-span-2">
          <Button type="submit">Save changes</Button>
        </div>
      </form>
    </Card>
  );
}

function EvidencePanel({ finding, onChanged }: { finding: FindingDetail; onChanged: () => void }) {
  const [kind, setKind] = useState<"note" | "http" | "file">("note");
  const [error, setError] = useState<string | null>(null);
  const [verified, setVerified] = useState<Record<number, boolean>>({});

  async function remove(e: Evidence) {
    if (!window.confirm("Delete this evidence item?")) return;
    try {
      await api.deleteEvidence(e.id);
      onChanged();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function verify(e: Evidence) {
    try {
      const res = await api.verifyEvidence(e.id);
      setVerified((v) => ({ ...v, [e.id]: res.intact }));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <h3 className="mb-3 text-sm font-semibold text-white">Evidence ({finding.evidence.length})</h3>
      {error && <ErrorBox message={error} />}
      {finding.evidence.length === 0 && (
        <p className="text-sm text-slate-500">No evidence yet. A finding cannot be confirmed without evidence.</p>
      )}
      <div className="space-y-3">
        {finding.evidence.map((e) => (
          <div key={e.id} className="border-ink-700 rounded-md border p-3 text-xs">
            <div className="flex flex-wrap items-center gap-2">
              <span className="bg-ink-700 rounded px-2 py-0.5 font-mono text-slate-300">{e.kind}</span>
              {e.kind === "http" && (
                <span className="font-mono break-all text-slate-300">
                  {e.method} {e.url} {e.status_code != null && `→ ${e.status_code}`}
                </span>
              )}
              {e.kind === "file" && (
                <span className="text-slate-300">
                  {e.file_name} ({e.content_type}, {formatBytes(e.file_size)})
                </span>
              )}
              <span className="ml-auto text-slate-500">{new Date(e.captured_at).toLocaleString()}</span>
            </div>
            {e.summary && <p className="mt-1 text-slate-300">{e.summary}</p>}
            {e.kind === "note" && e.response_text && <p className="mt-1 whitespace-pre-wrap text-slate-200">{e.response_text}</p>}
            {e.kind === "http" && (
              <details className="mt-2">
                <summary className="cursor-pointer text-slate-400">Request / response (redacted)</summary>
                {e.request_text && <pre className="bg-ink-950 mt-2 max-h-60 overflow-auto rounded p-2 whitespace-pre-wrap">{e.request_text}</pre>}
                {e.response_text && <pre className="bg-ink-950 mt-2 max-h-80 overflow-auto rounded p-2 whitespace-pre-wrap">{e.response_text}</pre>}
                {e.reproduction_steps && (
                  <pre className="bg-ink-950 mt-2 overflow-auto rounded p-2 whitespace-pre-wrap">{e.reproduction_steps}</pre>
                )}
                {e.scope_check && <p className="mt-1 text-slate-500">Scope: {e.scope_check}</p>}
              </details>
            )}
            {e.kind === "file" && (
              <div className="mt-2">
                {e.content_type?.startsWith("image/") && (
                  <img src={api.evidenceFileUrl(e.id)} alt={e.file_name ?? "evidence"} className="border-ink-700 max-h-64 rounded border" />
                )}
                {!e.redacted && <p className="text-warn mt-1">Binary file: cannot be redacted automatically. Make sure it shows no secrets.</p>}
              </div>
            )}
            <div className="mt-2 flex flex-wrap items-center gap-3 text-slate-500">
              <span className="font-mono" title={e.sha256 ?? ""}>
                sha256 {e.sha256?.slice(0, 16)}…
              </span>
              <button className="text-accent hover:underline" onClick={() => verify(e)}>
                Verify integrity
              </button>
              {verified[e.id] !== undefined && (
                <span className={verified[e.id] ? "text-accent" : "text-danger"}>
                  {verified[e.id] ? "intact" : "MODIFIED since capture"}
                </span>
              )}
              {e.kind === "file" && (
                <a className="text-accent hover:underline" href={api.evidenceFileUrl(e.id)} target="_blank" rel="noreferrer">
                  Open file
                </a>
              )}
              <button className="text-danger ml-auto hover:underline" onClick={() => remove(e)}>
                Delete
              </button>
            </div>
          </div>
        ))}
      </div>

      <div className="border-ink-700 mt-4 border-t pt-4">
        <div className="mb-3 flex gap-2">
          {(["note", "http", "file"] as const).map((k) => (
            <button
              key={k}
              onClick={() => setKind(k)}
              className={`rounded px-3 py-1 text-xs ${kind === k ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
            >
              {k === "note" ? "Add note" : k === "http" ? "Add request/response" : "Attach file"}
            </button>
          ))}
        </div>
        <AddEvidence key={kind} kind={kind} finding={finding} onAdded={onChanged} />
      </div>
    </Card>
  );
}

function readBase64(file: File): Promise<string> {
  return new Promise((resolve, reject) => {
    const reader = new FileReader();
    reader.onload = () => resolve(String(reader.result).split(",", 2)[1] ?? "");
    reader.onerror = () => reject(new Error("Could not read the file"));
    reader.readAsDataURL(file);
  });
}

function AddEvidence({ kind, finding, onAdded }: { kind: "note" | "http" | "file"; finding: FindingDetail; onAdded: () => void }) {
  const [summary, setSummary] = useState("");
  const [text, setText] = useState("");
  const [url, setUrl] = useState(finding.affected_url ?? "");
  const [method, setMethod] = useState("GET");
  const [status, setStatus] = useState("");
  const [req, setReq] = useState("");
  const [res, setRes] = useState("");
  const [file, setFile] = useState<File | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  useEffect(() => setError(null), [kind]);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    setSaving(true);
    try {
      let body: EvidenceCreate;
      if (kind === "note") body = { kind, summary, text };
      else if (kind === "http")
        body = {
          kind,
          summary,
          url,
          method,
          request_text: req,
          response_text: res,
          ...(status ? { status_code: Number(status) } : {}),
        };
      else {
        if (!file) throw new Error("Choose a file");
        if (file.size > MAX_UPLOAD) throw new Error("File is larger than 8 MB");
        body = {
          kind,
          summary,
          file_name: file.name,
          content_type: file.type || "application/octet-stream",
          content_base64: await readBase64(file),
        };
      }
      await api.addEvidence(finding.id, body);
      setSummary("");
      setText("");
      setReq("");
      setRes("");
      setFile(null);
      onAdded();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <form onSubmit={submit} className="space-y-2">
      <input className={inputClass} placeholder="Short summary" value={summary} onChange={(e) => setSummary(e.target.value)} />
      {kind === "note" && (
        <textarea className={`${inputClass} h-24`} placeholder="What did you observe?" value={text} onChange={(e) => setText(e.target.value)} />
      )}
      {kind === "http" && (
        <>
          <div className="grid grid-cols-[90px_1fr_90px] gap-2">
            <input className={inputClass} value={method} onChange={(e) => setMethod(e.target.value)} aria-label="Method" />
            <input className={inputClass} value={url} onChange={(e) => setUrl(e.target.value)} placeholder="In-scope URL" aria-label="URL" />
            <input className={inputClass} value={status} onChange={(e) => setStatus(e.target.value)} placeholder="Status" aria-label="Status code" />
          </div>
          <textarea className={`${inputClass} h-24 font-mono text-xs`} placeholder="Raw request" value={req} onChange={(e) => setReq(e.target.value)} />
          <textarea className={`${inputClass} h-24 font-mono text-xs`} placeholder="Raw response" value={res} onChange={(e) => setRes(e.target.value)} />
        </>
      )}
      {kind === "file" && (
        <input
          type="file"
          accept="image/png,image/jpeg,image/gif,image/webp,text/plain,application/json,application/pdf,video/mp4"
          className="text-xs text-slate-300"
          onChange={(e) => setFile(e.target.files?.[0] ?? null)}
          aria-label="Evidence file"
        />
      )}
      {error && <ErrorBox message={error} />}
      <div className="flex items-center gap-3">
        <Button type="submit" disabled={saving}>
          {saving ? "Saving…" : "Save evidence"}
        </Button>
        <span className="text-xs text-slate-500">
          Cookies, tokens, keys, emails and card numbers are redacted before storage.
        </span>
      </div>
    </form>
  );
}
