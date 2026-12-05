import { useEffect, useMemo, useState } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { api, type AIAnalysis as Analysis, type Hypothesis, type HypothesisReview, type Program } from "../api/client";
import { CATEGORY_NAMES } from "../api/labels";
import { useAsync } from "../api/useAsync";
import { Card, ErrorBox, PageTitle, SeverityBadge } from "../components/ui";

const input =
  "rounded-md border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-slate-100 outline-none focus:border-accent";

export { CATEGORY_NAMES };

const PRIORITY_STYLE: Record<string, string> = {
  high: "bg-danger/15 text-danger",
  medium: "bg-warn/15 text-warn",
  low: "bg-ink-600 text-slate-300",
};

export default function AIAnalysisPage() {
  const programs = useAsync(api.listPrograms);
  const settings = useAsync(api.aiSettings);
  const [params, setParams] = useSearchParams();
  const selectedId = Number(params.get("program")) || programs.data?.[0]?.id || null;
  const program = programs.data?.find((p) => p.id === selectedId) ?? null;

  return (
    <>
      <PageTitle
        title="AI Analysis"
        subtitle="Turns recon data into prioritised, safe-to-check hypotheses. Hypotheses are leads, not findings."
      />
      <div className="mb-4 flex flex-wrap items-center gap-3">
        {!!programs.data?.length && (
          <>
            <label className="text-xs text-slate-400" htmlFor="ai-program">
              Program
            </label>
            <select
              id="ai-program"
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
          </>
        )}
        {settings.data && (
          <span className="text-xs text-slate-400">
            Engine:{" "}
            <span className="font-mono text-slate-200">
              {settings.data.provider === "none" ? "rules only" : `${settings.data.provider} · ${settings.data.model}`}
            </span>{" "}
            <Link to="/ai-settings" className="text-accent hover:underline">
              change
            </Link>
          </span>
        )}
      </div>
      {programs.data?.length === 0 && (
        <Card>
          <p className="text-sm text-slate-400">Add a program and run recon first.</p>
        </Card>
      )}
      {program && <ProgramAnalysis key={program.id} program={program} />}
    </>
  );
}

function ProgramAnalysis({ program }: { program: Program }) {
  const analyses = useAsync(() => api.listAnalyses(program.id));
  const [error, setError] = useState<string | null>(null);
  const latest = analyses.data?.[0];
  const running = latest?.status === "pending" || latest?.status === "running";

  useEffect(() => {
    if (!running) return;
    const t = window.setInterval(analyses.reload, 2000);
    return () => window.clearInterval(t);
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [running]);

  async function start() {
    setError(null);
    try {
      await api.startAnalysis(program.id);
      analyses.reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <div className="space-y-6">
      <Card>
        <div className="flex flex-wrap items-center gap-3">
          <button
            onClick={start}
            disabled={running}
            className="bg-accent text-ink-950 rounded-md px-4 py-2 text-sm font-semibold disabled:opacity-50"
          >
            {running ? "Analysing… (local models can take a few minutes)" : "Analyse attack surface"}
          </button>
          <span className="text-xs text-slate-500">
            Uses the latest recon results for {program.name}. No requests are sent to the target.
          </span>
        </div>
        {error && (
          <div className="mt-3">
            <ErrorBox message={error} />
          </div>
        )}
      </Card>
      {analyses.error && <ErrorBox message={analyses.error} />}
      {latest && <AnalysisView analysis={latest} onReviewed={analyses.reload} />}
      {analyses.data && analyses.data.length > 1 && (
        <p className="text-xs text-slate-500">
          {analyses.data.length - 1} earlier analysis run(s) are kept in the database.
        </p>
      )}
    </div>
  );
}

function AnalysisView({ analysis, onReviewed }: { analysis: Analysis; onReviewed: () => void }) {
  const hyps = analysis.result.hypotheses ?? [];
  const [category, setCategory] = useState("");
  const counts = useMemo(() => {
    const c: Record<string, number> = {};
    hyps.forEach((h) => (c[h.category] = (c[h.category] ?? 0) + 1));
    return Object.entries(c).sort((a, b) => b[1] - a[1]);
  }, [hyps]);
  const shown = category ? hyps.filter((h) => h.category === category) : hyps;

  if (analysis.status === "pending" || analysis.status === "running") {
    return (
      <Card>
        <p className="text-accent animate-pulse text-sm">Analysis #{analysis.id} is running…</p>
      </Card>
    );
  }
  if (analysis.status === "failed") {
    return <ErrorBox message={`Analysis #${analysis.id} failed: ${analysis.error}`} />;
  }

  return (
    <>
      <Card>
        <div className="mb-2 flex flex-wrap items-center gap-3 text-xs text-slate-400">
          <span className="font-mono">#{analysis.id}</span>
          <span>
            engine <span className="font-mono text-slate-200">{analysis.engine}</span>
          </span>
          {analysis.duration_ms != null && <span>{(analysis.duration_ms / 1000).toFixed(1)} s</span>}
          <span>
            input: {analysis.input_stats.assets ?? 0} hosts, {analysis.input_stats.endpoints ?? 0} URLs
          </span>
          <span className="ml-auto">{new Date(analysis.created_at).toLocaleString()}</span>
        </div>
        <p className="text-sm text-slate-200">{analysis.summary}</p>
        {analysis.notes.length > 0 && (
          <ul className="text-warn mt-3 list-disc space-y-1 pl-5 text-xs">
            {analysis.notes.map((n, i) => (
              <li key={i}>{n}</li>
            ))}
          </ul>
        )}
      </Card>

      <div className="flex flex-wrap gap-2">
        <button
          onClick={() => setCategory("")}
          className={`rounded px-2 py-1 text-xs ${category === "" ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
        >
          All ({hyps.length})
        </button>
        {counts.map(([c, n]) => (
          <button
            key={c}
            onClick={() => setCategory(c)}
            className={`rounded px-2 py-1 text-xs ${category === c ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
          >
            {CATEGORY_NAMES[c] ?? c} ({n})
          </button>
        ))}
      </div>

      {hyps.length === 0 && (
        <Card>
          <p className="text-sm text-slate-500">No hypotheses. Run a recon scan first so there is data to review.</p>
        </Card>
      )}
      <div className="grid gap-3 lg:grid-cols-2">
        {shown.map((h, i) => (
          <HypothesisCard
            key={`${h.category}-${h.target_url}-${i}`}
            h={h}
            analysisId={analysis.id}
            index={hyps.indexOf(h)}
            review={analysis.result.reviews?.[String(hyps.indexOf(h))]}
            onReviewed={onReviewed}
          />
        ))}
      </div>
    </>
  );
}

function HypothesisCard({
  h,
  analysisId,
  index,
  review,
  onReviewed,
}: {
  h: Hypothesis;
  analysisId: number;
  index: number;
  review?: HypothesisReview;
  onReviewed: () => void;
}) {
  const navigate = useNavigate();
  const [error, setError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function decide(decision: "accept" | "reject") {
    setSaving(true);
    setError(null);
    try {
      const res = await api.reviewHypothesis(analysisId, index, decision);
      if (res.finding_id) navigate(`/findings?id=${res.finding_id}`);
      else onReviewed();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  return (
    <Card className={review?.decision === "reject" ? "opacity-50" : ""}>
      <div className="flex flex-wrap items-center gap-2">
        <span className={`rounded px-2 py-0.5 font-mono text-[11px] uppercase ${PRIORITY_STYLE[h.priority]}`}>
          {h.priority}
        </span>
        <span className="text-xs text-slate-400">{CATEGORY_NAMES[h.category] ?? h.category}</span>
        {h.suggested_severity && (
          <span className="text-xs text-slate-500">
            suggested severity <SeverityBadge severity={h.suggested_severity} />
          </span>
        )}
        <span className="ml-auto font-mono text-[11px] text-slate-500" title="Model/heuristic confidence that this is worth checking">
          {Math.round(h.confidence * 100)}%
        </span>
      </div>
      <h3 className="mt-2 text-sm font-semibold text-white">{h.title}</h3>
      <p className="mt-1 font-mono text-xs break-all text-slate-400">{h.target_url}</p>
      <p className="mt-2 text-sm text-slate-300">{h.rationale}</p>
      {h.safe_checks.length > 0 && (
        <ul className="mt-2 list-disc space-y-1 pl-5 text-xs text-slate-400">
          {h.safe_checks.map((c, i) => (
            <li key={i}>{c}</li>
          ))}
        </ul>
      )}
      {(h.fp_warnings ?? []).length > 0 && (
        <ul className="text-warn mt-2 list-disc space-y-0.5 pl-5 text-[11px]">
          {h.fp_warnings.map((w, i) => (
            <li key={i}>{w}</li>
          ))}
        </ul>
      )}
      {(h.evidence_refs ?? []).length > 0 && (
        <p className="mt-1 text-[11px] text-slate-500">Based on: {h.evidence_refs.join(" · ")}</p>
      )}
      <div className="mt-3 flex flex-wrap items-center gap-3">
        {review ? (
          <span className="text-xs text-slate-400">
            {review.decision === "accept" ? "Accepted" : "Rejected"} {new Date(review.at).toLocaleString()}
            {review.finding_id && (
              <>
                {" "}·{" "}
                <Link to={`/findings?id=${review.finding_id}`} className="text-accent hover:underline">
                  finding #{review.finding_id}
                </Link>
              </>
            )}
          </span>
        ) : (
          <>
            <button onClick={() => decide("accept")} disabled={saving} className="text-accent text-xs hover:underline disabled:opacity-50">
              Accept as unverified finding →
            </button>
            <button onClick={() => decide("reject")} disabled={saving} className="text-xs text-slate-400 hover:underline disabled:opacity-50">
              Reject
            </button>
            <span className="text-[11px] text-slate-500">Human review: nothing is tested or confirmed automatically.</span>
          </>
        )}
      </div>
      {error && (
        <div className="mt-2">
          <ErrorBox message={error} />
        </div>
      )}
    </Card>
  );
}
