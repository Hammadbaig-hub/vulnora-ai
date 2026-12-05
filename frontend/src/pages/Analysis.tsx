import { useEffect, useState } from "react";
import { Link } from "react-router";
import {
  api,
  ApiError,
  type AnalysisRun,
  type Platform,
  type ScopeEntry,
} from "../api/client";
import { CATEGORY_NAMES, CLASSIFICATION_HELP, CLASSIFICATION_LABELS, CLASSIFICATIONS } from "../api/labels";
import { useAsync } from "../api/useAsync";
import {
  Button,
  Card,
  ClassificationBadge,
  ErrorBox,
  inputClass,
  Loading,
  PageTitle,
  ProgressBar,
  SeverityBadge,
  StatCard,
} from "../components/ui";

const STAGES = [
  ["scope_import", "Import scope"],
  ["scope_validation", "Validate scope"],
  ["classification", "Classify assets & endpoints"],
  ["modules", "Analysis modules"],
  ["lab_verification", "Local-lab verification"],
  ["correlation", "Correlate & filter false positives"],
  ["ai_review", "AI review (optional)"],
  ["findings", "Findings"],
  ["report", "Report summary"],
] as const;
const ACTIVE = ["pending", "running"];
const RESUMABLE = ["interrupted", "failed", "stopped"];

function errorText(err: unknown): string {
  return err instanceof ApiError || err instanceof Error ? err.message : String(err);
}

// ------------------------------------------------------------------- start form
function StartForm({ onStarted, onProgram }: {
  onStarted: (run: AnalysisRun) => void;
  onProgram: (id: number | null) => void;
}) {
  const programs = useAsync(() => api.listPrograms(), []);
  const [mode, setMode] = useState<"existing" | "new">("new");
  const [programId, setProgramId] = useState<number | "">("");
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState<Platform>("hackerone");
  const [programUrl, setProgramUrl] = useState("");
  const [inScope, setInScope] = useState("");
  const [outOfScope, setOutOfScope] = useState("");
  const [policy, setPolicy] = useState("");
  const [labVerification, setLabVerification] = useState(true);
  const [aiReview, setAiReview] = useState(false);
  const [hypotheses, setHypotheses] = useState(true);
  const [preview, setPreview] = useState<ScopeEntry[] | null>(null);
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    if (programs.data && programs.data.length > 0 && programId === "") {
      setMode("existing");
      setProgramId(programs.data[0].id);
    }
  }, [programs.data, programId]);

  useEffect(() => {
    onProgram(mode === "existing" && programId !== "" ? Number(programId) : null);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [mode, programId]);

  useEffect(() => {
    if (mode !== "existing" || programId === "") return;
    const p = programs.data?.find((x) => x.id === programId);
    if (p) setPolicy(p.policy_notes ?? "");
  }, [mode, programId, programs.data]);

  async function doPreview() {
    setError(null);
    try {
      setPreview((await api.previewScope(inScope, outOfScope)).entries);
    } catch (err) {
      setError(errorText(err));
    }
  }

  async function start() {
    setError(null);
    if (mode === "new" && !name.trim()) return setError("Give the new program a name.");
    if (mode === "existing" && programId === "") return setError("Choose a program.");
    setBusy(true);
    try {
      const run = await api.startFullAnalysis({
        ...(mode === "existing"
          ? { program_id: Number(programId) }
          : { program: { name: name.trim(), platform, program_url: programUrl.trim() || null } }),
        in_scope: inScope,
        out_of_scope: outOfScope,
        policy: policy || null,
        options: { lab_verification: labVerification, ai_review: aiReview, include_hypotheses: hypotheses },
      });
      setPreview(null);
      onStarted(run);
      programs.reload();
    } catch (err) {
      setError(errorText(err));
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <h2 className="mb-3 font-semibold text-white">New analysis</h2>
      <div className="mb-3 flex gap-4 text-sm text-slate-300">
        <label className="flex items-center gap-2">
          <input type="radio" checked={mode === "existing"} onChange={() => setMode("existing")} /> Existing program
        </label>
        <label className="flex items-center gap-2">
          <input type="radio" checked={mode === "new"} onChange={() => setMode("new")} /> New program
        </label>
      </div>
      {mode === "existing" ? (
        <select
          aria-label="Program"
          className={inputClass}
          value={programId}
          onChange={(e) => setProgramId(e.target.value ? Number(e.target.value) : "")}
        >
          {(programs.data ?? []).map((p) => (
            <option key={p.id} value={p.id}>
              {p.name}
            </option>
          ))}
        </select>
      ) : (
        <div className="grid gap-2 md:grid-cols-3">
          <input aria-label="Program name" placeholder="Program name" className={inputClass} value={name}
            onChange={(e) => setName(e.target.value)} />
          <select aria-label="Platform" className={inputClass} value={platform}
            onChange={(e) => setPlatform(e.target.value as Platform)}>
            <option value="hackerone">HackerOne</option>
            <option value="bugcrowd">Bugcrowd</option>
            <option value="custom">Custom / private</option>
          </select>
          <input aria-label="Program URL" placeholder="Program URL (optional)" className={inputClass}
            value={programUrl} onChange={(e) => setProgramUrl(e.target.value)} />
        </div>
      )}
      <div className="mt-3 grid gap-3 md:grid-cols-2">
        <label className="text-xs text-slate-400">
          In scope (one per line: hosts, *.wildcards, URLs, IPs, CIDRs)
          <textarea aria-label="In scope" rows={7} className={`${inputClass} mt-1 font-mono`} value={inScope}
            placeholder={"app.example.com\n*.api.example.com\nhttps://example.com/app"}
            onChange={(e) => setInScope(e.target.value)} />
        </label>
        <label className="text-xs text-slate-400">
          Out of scope (always wins; paths like /admin allowed)
          <textarea aria-label="Out of scope" rows={7} className={`${inputClass} mt-1 font-mono`}
            value={outOfScope} placeholder={"admin.example.com\n/internal"}
            onChange={(e) => setOutOfScope(e.target.value)} />
        </label>
      </div>
      <label className="mt-3 block text-xs text-slate-400">
        Testing policy and restrictions (paste the program rules)
        <textarea aria-label="Policy" rows={4} className={`${inputClass} mt-1`} value={policy}
          onChange={(e) => setPolicy(e.target.value)} />
      </label>
      <div className="mt-3 flex flex-wrap gap-4 text-sm text-slate-300">
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={labVerification} onChange={(e) => setLabVerification(e.target.checked)} />
          Local-lab verification (only for loopback / *.localhost scope)
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={aiReview} onChange={(e) => setAiReview(e.target.checked)} />
          AI second opinion (can only lower confidence)
        </label>
        <label className="flex items-center gap-2">
          <input type="checkbox" checked={hypotheses} onChange={(e) => setHypotheses(e.target.checked)} />
          Keep top hypotheses as findings
        </label>
      </div>
      <p className="mt-3 text-xs text-slate-500">
        Public program assets are analysed passively (scope, stored recon data and evidence). Nothing is exploited and no
        request is sent to them. Unknown and out-of-scope assets are rejected.
      </p>
      {error && (
        <div className="mt-3">
          <ErrorBox message={error} />
        </div>
      )}
      <div className="mt-4 flex gap-2">
        <Button tone="secondary" onClick={doPreview} disabled={busy}>
          Preview scope
        </Button>
        <Button onClick={start} disabled={busy}>
          {busy ? "Starting…" : "START ANALYSIS"}
        </Button>
      </div>
      {preview && <ScopeTable entries={preview} />}
    </Card>
  );
}

function ScopeTable({ entries }: { entries: ScopeEntry[] }) {
  if (entries.length === 0) return <p className="mt-3 text-sm text-slate-500">No entries.</p>;
  return (
    <table className="mt-3 w-full text-left text-xs">
      <thead className="text-slate-500">
        <tr>
          <th className="py-1">List</th>
          <th>Entry</th>
          <th>Type</th>
          <th>Normalised</th>
          <th>Result</th>
        </tr>
      </thead>
      <tbody>
        {entries.map((e) => (
          <tr key={`${e.list}-${e.line}`} className="border-ink-700 border-t">
            <td className="py-1">{e.list === "in_scope" ? "In" : "Out"}</td>
            <td className="font-mono">{e.raw}</td>
            <td>{e.target_type ?? "-"}</td>
            <td className="font-mono">{e.value ?? "-"}</td>
            <td className={e.status === "invalid" ? "text-danger" : e.status === "valid" ? "text-accent" : "text-slate-400"}>
              {e.status}
              {e.reason ? `: ${e.reason}` : ""}
            </td>
          </tr>
        ))}
      </tbody>
    </table>
  );
}

// ------------------------------------------------------------------- run view
function RunView({ runId, onChange }: { runId: number; onChange: () => void }) {
  const [run, setRun] = useState<AnalysisRun | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [tick, setTick] = useState(0);

  useEffect(() => {
    let alive = true;
    let timer: ReturnType<typeof setTimeout> | undefined;
    const load = async () => {
      try {
        const r = await api.getAnalysisRun(runId);
        if (!alive) return;
        setRun(r);
        setError(null);
        if (ACTIVE.includes(r.status)) timer = setTimeout(load, 1500);
        else onChange();
      } catch (err) {
        if (alive) setError(errorText(err));
      }
    };
    load();
    return () => {
      alive = false;
      if (timer) clearTimeout(timer);
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [runId, tick]);

  async function act(fn: (id: number) => Promise<AnalysisRun>) {
    try {
      await fn(runId);
      setTick((t) => t + 1); // reload and resume polling
    } catch (err) {
      setError(errorText(err));
    }
  }

  if (error) return <ErrorBox message={error} />;
  if (!run) return <Loading />;
  const done: string[] = run.log.map((l) => l.stage);
  const results = run.stats.results;
  const ctx = run.stats.context;
  return (
    <Card>
      <div className="flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-semibold text-white">
          Analysis #{run.id} · <span className="font-mono text-sm">{run.status}</span>
        </h2>
        <div className="flex gap-2">
          {ACTIVE.includes(run.status) && (
            <Button tone="danger" onClick={() => act(api.stopAnalysis)}>
              Stop
            </Button>
          )}
          {RESUMABLE.includes(run.status) && (
            <Button tone="secondary" onClick={() => act(api.resumeAnalysis)}>
              Resume
            </Button>
          )}
        </div>
      </div>
      <div className="mt-3">
        <ProgressBar value={run.progress} />
        <div className="mt-1 text-xs text-slate-400">
          {Math.round(run.progress)}% · stage: {run.stage}
        </div>
      </div>
      <ol className="mt-3 grid gap-1 text-xs md:grid-cols-3">
        {STAGES.map(([id, label]) => (
          <li key={id} className={done.includes(id) || run.status === "completed" ? "text-accent" : "text-slate-500"}>
            {done.includes(id) || run.status === "completed" ? "✓" : "○"} {label}
          </li>
        ))}
      </ol>
      {run.summary && <p className="mt-3 text-sm text-slate-300">{run.summary}</p>}
      {run.error && <p className="text-danger mt-2 font-mono text-xs">{run.error}</p>}

      {Object.keys(run.modules).length > 0 && (
        <table className="mt-4 w-full text-left text-sm">
          <thead className="text-xs text-slate-500">
            <tr>
              <th className="py-1">Module</th>
              <th>Status</th>
              <th className="text-right">Signals</th>
            </tr>
          </thead>
          <tbody>
            {Object.entries(run.modules).map(([id, m]) => (
              <tr key={id} className="border-ink-700 border-t">
                <td className="py-1">{m.name}</td>
                <td className="font-mono text-xs">{m.status}</td>
                <td className="text-right font-mono">{m.signals}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}

      {ctx && (
        <div className="mt-4 grid grid-cols-2 gap-2 text-xs text-slate-400 md:grid-cols-4">
          <div>URLs / endpoints: <b className="text-white">{ctx.endpoints}</b></div>
          <div>Parameters: <b className="text-white">{ctx.parameters}</b></div>
          <div>Sensitive endpoints: <b className="text-white">{ctx.sensitive_endpoints}</b></div>
          <div>Evidence analysed: <b className="text-white">{ctx.exchanges}</b></div>
          <div className="col-span-2 md:col-span-4">
            Mode: {run.stats.lab_mode ? "local verification lab (active verification allowed)" : "public program (passive only)"}
            {" · "}rejected as not in scope: {Object.entries(ctx.rejected).map(([k, v]) => `${k} ${v}`).join(", ")}
          </div>
        </div>
      )}

      {results && (
        <>
          <div className="mt-4 flex flex-wrap gap-2">
            {CLASSIFICATIONS.map((c) => (
              <Link
                key={c}
                to={`/findings?program=${run.program_id}&classification=${c}`}
                title={CLASSIFICATION_HELP[c]}
                className="border-ink-700 hover:bg-ink-800 rounded border px-2 py-1 text-xs"
              >
                <ClassificationBadge value={c} />{" "}
                <span className="font-mono text-white">{results.by_classification[c] ?? 0}</span>
              </Link>
            ))}
          </div>
          {results.top.length > 0 && (
            <table className="mt-4 w-full text-left text-xs">
              <thead className="text-slate-500">
                <tr>
                  <th className="py-1">Result</th>
                  <th>Category</th>
                  <th>Severity</th>
                  <th>Evidence</th>
                  <th className="text-right">Confidence</th>
                </tr>
              </thead>
              <tbody>
                {results.top.map((s, i) => (
                  <tr key={i} className="border-ink-700 border-t align-top">
                    <td className="py-1">
                      <div className="text-slate-200">{s.title}</div>
                      <div className="font-mono break-all text-slate-500">{s.url}</div>
                    </td>
                    <td>{CATEGORY_NAMES[s.category] ?? s.category}</td>
                    <td><SeverityBadge severity={s.severity} /></td>
                    <td><ClassificationBadge value={s.classification} /></td>
                    <td className="text-right font-mono">{Math.round(s.confidence * 100)}%</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
          {results.secure_observations.length > 0 && (
            <details className="mt-3 text-xs text-slate-400">
              <summary>Protections observed ({results.secure_observations.length})</summary>
              <ul className="mt-1 list-disc pl-5">
                {results.secure_observations.map((s, i) => (
                  <li key={i}>
                    {s.title} <span className="font-mono">{s.url}</span>
                  </li>
                ))}
              </ul>
            </details>
          )}
        </>
      )}

      <details className="mt-4 text-xs">
        <summary className="cursor-pointer text-slate-400">Analysis log ({run.log.length})</summary>
        <ul className="mt-2 space-y-1 font-mono text-slate-400">
          {run.log.map((l, i) => (
            <li key={i}>
              <span className="text-slate-600">{l.at.slice(11, 19)}</span> [{l.stage}] {l.message}
            </li>
          ))}
        </ul>
      </details>
    </Card>
  );
}

// ------------------------------------------------------------- program overview
function ProgramOverview({ programId, onOpenRun, refresh }: {
  programId: number;
  onOpenRun: (id: number) => void;
  refresh: number;
}) {
  const runs = useAsync(() => api.listAnalysisRuns(programId), [programId, refresh]);
  const restrictions = useAsync(() => api.restrictions(programId), [programId, refresh]);
  const registry = useAsync(() => api.scopeRegistry(programId), [programId, refresh]);
  const r = restrictions.data;
  const reg = registry.data;
  return (
    <div className="grid gap-4 lg:grid-cols-2">
      <Card>
        <h3 className="mb-2 font-semibold text-white">Scope registry</h3>
        {reg ? (
          <>
            <div className="grid grid-cols-4 gap-2">
              <StatCard label="In scope" value={reg.counts.in_scope ?? 0} tone="good" />
              <StatCard label="Out of scope" value={reg.counts.out_of_scope ?? 0} tone="bad" />
              <StatCard label="Unknown" value={reg.counts.unknown ?? 0} tone="warn" />
              <StatCard label="Invalid" value={reg.counts.invalid ?? 0} />
            </div>
            <h4 className="mt-3 text-xs text-slate-500 uppercase">Excluded assets & rules</h4>
            <ul className="mt-1 max-h-40 overflow-auto font-mono text-xs text-slate-400">
              {reg.out_of_scope_rules.map((x) => (
                <li key={`r${x.id}`}>rule · {x.target_type}: {x.value}</li>
              ))}
              {reg.excluded_assets.map((a) => (
                <li key={`a${a.id}`}>
                  {a.scope_status} · {a.host} {a.reason ? `(${a.reason})` : ""}
                </li>
              ))}
              {reg.out_of_scope_rules.length + reg.excluded_assets.length === 0 && <li>none</li>}
            </ul>
          </>
        ) : (
          <Loading />
        )}
      </Card>
      <Card>
        <h3 className="mb-2 font-semibold text-white">Program restrictions</h3>
        {r ? (
          <ul className="space-y-1 text-sm text-slate-300">
            <li>Automated testing: {r.automated_testing_allowed ? "not restricted by policy" : "restricted (passive only)"}</li>
            <li>Rate limit from policy: {r.max_requests_per_second ?? "none stated"} req/s</li>
            <li>Allowed methods: {r.allowed_methods}</li>
            <li>
              Required headers:{" "}
              {Object.entries(r.required_headers).map(([k, v]) => `${k}: ${v}`).join(", ") || "none"}
            </li>
            <li>
              Not accepted:{" "}
              {r.excluded_categories.map((c) => CATEGORY_NAMES[c] ?? c).join(", ") || "none recognised"}
            </li>
            <li>Forbidden: {r.forbidden_activities.join(", ") || "none recognised"}</li>
            {r.notes.map((n, i) => (
              <li key={i} className="text-warn text-xs">{n}</li>
            ))}
          </ul>
        ) : (
          <Loading />
        )}
      </Card>
      <Card className="lg:col-span-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="font-semibold text-white">Analysis history & reports</h3>
          <div className="flex flex-wrap gap-2 text-xs">
            {(["technical", "executive"] as const).map((kind) =>
              ["pdf", "html", "markdown", "json", "csv"].map((fmt) => (
                <a
                  key={`${kind}-${fmt}`}
                  href={api.programReportUrl(programId, kind, fmt)}
                  className="border-ink-700 hover:bg-ink-800 rounded border px-2 py-1 text-slate-300"
                >
                  {kind === "technical" ? "Technical" : "Executive"} · {fmt.toUpperCase()}
                </a>
              )),
            )}
          </div>
        </div>
        <table className="mt-3 w-full text-left text-sm">
          <thead className="text-xs text-slate-500">
            <tr>
              <th className="py-1">Run</th>
              <th>Status</th>
              <th>Started</th>
              <th>Summary</th>
            </tr>
          </thead>
          <tbody>
            {(runs.data ?? []).map((run) => (
              <tr key={run.id} className="border-ink-700 hover:bg-ink-800 cursor-pointer border-t"
                onClick={() => onOpenRun(run.id)}>
                <td className="py-1 font-mono">#{run.id}</td>
                <td className="font-mono text-xs">{run.status}</td>
                <td className="text-xs text-slate-400">{run.created_at.slice(0, 16).replace("T", " ")}</td>
                <td className="text-xs text-slate-400">{run.summary ?? "-"}</td>
              </tr>
            ))}
            {runs.data?.length === 0 && (
              <tr>
                <td colSpan={4} className="py-2 text-sm text-slate-500">No analysis yet.</td>
              </tr>
            )}
          </tbody>
        </table>
      </Card>
    </div>
  );
}

export default function Analysis() {
  const [runId, setRunId] = useState<number | null>(null);
  const [programId, setProgramId] = useState<number | null>(null);
  const [refresh, setRefresh] = useState(0);
  return (
    <div className="space-y-4">
      <PageTitle
        title="Analysis"
        subtitle="Provide the scope, press START ANALYSIS: scope validation → classification → all analysis modules → evidence correlation → false-positive filtering → report."
      />
      <div className="text-xs text-slate-500">
        {Object.entries(CLASSIFICATION_LABELS).map(([k, v]) => (
          <span key={k} className="mr-3" title={CLASSIFICATION_HELP[k]}>
            <ClassificationBadge value={k} /> <span className="sr-only">{v}</span>
          </span>
        ))}
      </div>
      <StartForm
        onProgram={(id) => {
          if (id !== null) setProgramId(id);
        }}
        onStarted={(run) => {
          setRunId(run.id);
          setProgramId(run.program_id);
          setRefresh((n) => n + 1);
        }}
      />
      {runId !== null && <RunView key={runId} runId={runId} onChange={() => setRefresh((n) => n + 1)} />}
      {programId !== null && (
        <ProgramOverview programId={programId} onOpenRun={setRunId} refresh={refresh} />
      )}
    </div>
  );
}
