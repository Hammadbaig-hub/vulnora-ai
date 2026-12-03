import { useEffect, useState, type FormEvent } from "react";
import { useSearchParams } from "react-router";
import {
  api,
  type ImportFormat,
  type Program,
  type RuleType,
  type ScopeDecision,
  type ScopeImportResult,
  type ScopeRule,
  type TargetType,
} from "../api/client";
import { useAsync } from "../api/useAsync";
import { Card, ErrorBox, PageTitle } from "../components/ui";

const input =
  "w-full rounded-md border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-slate-100 outline-none focus:border-accent";
const button = "rounded-md px-3 py-2 text-sm font-semibold disabled:opacity-50";
const METHODS = ["GET", "HEAD", "OPTIONS", "POST"];

export default function Scope() {
  const programs = useAsync(api.listPrograms);
  const [params, setParams] = useSearchParams();
  const selectedId = Number(params.get("program")) || programs.data?.[0]?.id || null;
  const program = programs.data?.find((p) => p.id === selectedId) ?? null;

  return (
    <>
      <PageTitle
        title="Scope Manager"
        subtitle="Default deny: only targets matching an in-scope rule and no out-of-scope rule can ever be tested."
      />
      {programs.error && <ErrorBox message={programs.error} />}
      {programs.data?.length === 0 && (
        <Card>
          <p className="text-sm text-slate-400">Add a program on the Programs page first.</p>
        </Card>
      )}
      {!!programs.data?.length && (
        <div className="mb-4 flex flex-wrap items-center gap-3">
          <label className="text-xs text-slate-400" htmlFor="program-select">
            Program
          </label>
          <select
            id="program-select"
            className={`${input} max-w-xs`}
            value={selectedId ?? ""}
            onChange={(e) => setParams({ program: e.target.value })}
          >
            {programs.data.map((p) => (
              <option key={p.id} value={p.id}>
                {p.name}
                {p.is_active ? "" : " (inactive)"}
              </option>
            ))}
          </select>
        </div>
      )}
      {program && <ProgramScope key={program.id} program={program} onProgramChange={programs.reload} />}
    </>
  );
}

function ProgramScope({ program, onProgramChange }: { program: Program; onProgramChange: () => void }) {
  const rules = useAsync(() => api.listRules(program.id));
  const [error, setError] = useState<string | null>(null);

  async function remove(rule: ScopeRule) {
    if (!window.confirm(`Remove rule ${rule.value}?`)) return;
    try {
      await api.deleteRule(program.id, rule.id);
      rules.reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  const inScope = rules.data?.filter((r) => r.rule_type === "in_scope") ?? [];
  const outScope = rules.data?.filter((r) => r.rule_type === "out_of_scope") ?? [];

  return (
    <div className="grid gap-6 xl:grid-cols-[1fr_380px]">
      <div className="space-y-6">
        {error && <ErrorBox message={error} />}
        {rules.error && <ErrorBox message={rules.error} />}
        {rules.data && inScope.length === 0 && (
          <div className="border-warn/40 bg-warn/10 text-warn rounded-md border px-4 py-3 text-sm">
            No in-scope rules yet: every target for this program is blocked.
          </div>
        )}
        <RuleList title="In scope" tone="text-accent" rules={inScope} onDelete={remove} />
        <RuleList title="Out of scope (always wins)" tone="text-danger" rules={outScope} onDelete={remove} />
        <ImportBox programId={program.id} onDone={rules.reload} />
      </div>
      <div className="space-y-6">
        <CheckBox programId={program.id} />
        <AddRule programId={program.id} onDone={rules.reload} />
        <PolicyBox program={program} onSaved={onProgramChange} />
      </div>
    </div>
  );
}

function RuleList({
  title,
  tone,
  rules,
  onDelete,
}: {
  title: string;
  tone: string;
  rules: ScopeRule[];
  onDelete: (r: ScopeRule) => void;
}) {
  return (
    <Card>
      <h2 className={`mb-3 text-sm font-semibold ${tone}`}>
        {title} <span className="text-slate-500">({rules.length})</span>
      </h2>
      {rules.length === 0 && <p className="text-sm text-slate-500">None.</p>}
      <ul className="divide-ink-700 divide-y">
        {rules.map((r) => (
          <li key={r.id} className="flex flex-wrap items-center gap-3 py-2 text-sm">
            <span className="bg-ink-700 rounded px-2 py-0.5 font-mono text-[11px] text-slate-300">{r.target_type}</span>
            <span className="font-mono break-all text-slate-100">{r.value}</span>
            {r.notes && <span className="truncate text-xs text-slate-500">{r.notes}</span>}
            <button onClick={() => onDelete(r)} className="text-danger ml-auto text-xs hover:underline">
              Remove
            </button>
          </li>
        ))}
      </ul>
    </Card>
  );
}

function CheckBox({ programId }: { programId: number }) {
  const [target, setTarget] = useState("");
  const [method, setMethod] = useState("GET");
  const [result, setResult] = useState<ScopeDecision | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      setResult(await api.checkTarget(programId, target, method));
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold text-white">Test a target</h2>
      <p className="mb-3 text-xs text-slate-500">Asks the enforcement engine. No traffic is sent.</p>
      <form onSubmit={onSubmit} className="space-y-2">
        <input
          className={input}
          placeholder="https://app.example.com/login"
          value={target}
          onChange={(e) => setTarget(e.target.value)}
          required
        />
        <div className="flex gap-2">
          <select className={`${input} w-32`} value={method} onChange={(e) => setMethod(e.target.value)}>
            {[...METHODS, "PUT", "DELETE"].map((m) => (
              <option key={m}>{m}</option>
            ))}
          </select>
          <button className={`${button} bg-ink-600 flex-1 text-white`}>Check</button>
        </div>
      </form>
      {error && <div className="mt-3"><ErrorBox message={error} /></div>}
      {result && (
        <div
          className={`mt-3 rounded-md border px-3 py-2 text-sm ${
            result.allowed ? "border-accent/40 bg-accent/10 text-accent" : "border-danger/40 bg-danger/10 text-danger"
          }`}
        >
          <div className="font-mono font-bold">{result.allowed ? "ALLOWED" : "BLOCKED"}</div>
          <div className="mt-1 break-all text-slate-300">{result.target}</div>
          <div className="mt-1 text-slate-300">{result.reason}</div>
          {result.matched_rule && <div className="mt-1 font-mono text-xs text-slate-400">rule: {result.matched_rule}</div>}
        </div>
      )}
    </Card>
  );
}

function AddRule({ programId, onDone }: { programId: number; onDone: () => void }) {
  const [ruleType, setRuleType] = useState<RuleType>("in_scope");
  const [targetType, setTargetType] = useState<TargetType | "auto">("auto");
  const [value, setValue] = useState("");
  const [error, setError] = useState<string | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.addRule(programId, { rule_type: ruleType, target_type: targetType, value });
      setValue("");
      onDone();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold text-white">Add a rule</h2>
      <form onSubmit={onSubmit} className="space-y-2">
        <div className="flex gap-2">
          <select className={input} value={ruleType} onChange={(e) => setRuleType(e.target.value as RuleType)}>
            <option value="in_scope">In scope</option>
            <option value="out_of_scope">Out of scope</option>
          </select>
          <select
            className={input}
            value={targetType}
            onChange={(e) => setTargetType(e.target.value as TargetType | "auto")}
          >
            {["auto", "domain", "wildcard", "url", "path", "ip", "cidr"].map((t) => (
              <option key={t}>{t}</option>
            ))}
          </select>
        </div>
        <input className={input} placeholder="*.example.com" value={value} onChange={(e) => setValue(e.target.value)} required />
        {error && <ErrorBox message={error} />}
        <button className={`${button} bg-accent text-ink-950 w-full`}>Add rule</button>
      </form>
    </Card>
  );
}

function ImportBox({ programId, onDone }: { programId: number; onDone: () => void }) {
  const [content, setContent] = useState("");
  const [format, setFormat] = useState<ImportFormat>("auto");
  const [replace, setReplace] = useState(false);
  const [result, setResult] = useState<ScopeImportResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function onFile(file: File | undefined) {
    if (file) setContent(await file.text());
  }

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    if (replace && !window.confirm("Replace ALL existing rules for this program?")) return;
    setBusy(true);
    setError(null);
    try {
      setResult(await api.importScope(programId, content, format, replace));
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <Card>
      <h2 className="mb-1 text-sm font-semibold text-white">Import scope</h2>
      <p className="mb-3 text-xs text-slate-500">
        Paste a HackerOne CSV / JSON, a JSON with in_scope / out_of_scope lists (Bugcrowd), or plain text with
        "In scope:" / "Out of scope:" headings. Prefix a line with ! to exclude it.
      </p>
      <form onSubmit={onSubmit} className="space-y-2">
        <textarea
          className={`${input} h-40 font-mono text-xs`}
          placeholder={"In scope:\n*.example.com\napi.example.com\n\nOut of scope:\nblog.example.com\n!/logout"}
          value={content}
          onChange={(e) => setContent(e.target.value)}
          required
        />
        <div className="flex flex-wrap items-center gap-3">
          <select className={`${input} w-44`} value={format} onChange={(e) => setFormat(e.target.value as ImportFormat)}>
            <option value="auto">Auto-detect</option>
            <option value="text">Plain text</option>
            <option value="hackerone_csv">HackerOne CSV</option>
            <option value="hackerone_json">HackerOne JSON</option>
            <option value="json">JSON (Bugcrowd)</option>
          </select>
          <input
            type="file"
            accept=".csv,.json,.txt"
            aria-label="Load scope file"
            className="text-xs text-slate-400"
            onChange={(e) => onFile(e.target.files?.[0])}
          />
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input type="checkbox" checked={replace} onChange={(e) => setReplace(e.target.checked)} />
            Replace existing rules
          </label>
          <button disabled={busy} className={`${button} bg-accent text-ink-950 ml-auto`}>
            {busy ? "Importing…" : "Import"}
          </button>
        </div>
      </form>
      {error && <div className="mt-3"><ErrorBox message={error} /></div>}
      {result && (
        <div className="mt-3 text-sm text-slate-300">
          Detected <span className="font-mono">{result.format}</span>: added {result.added.length}, skipped{" "}
          {result.skipped_existing} existing.
          {result.warnings.length > 0 && (
            <ul className="text-warn mt-2 list-disc space-y-1 pl-5 text-xs">
              {result.warnings.map((w, i) => (
                <li key={i}>{w}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </Card>
  );
}

function PolicyBox({ program, onSaved }: { program: Program; onSaved: () => void }) {
  const [active, setActive] = useState(program.is_active);
  const [rps, setRps] = useState(program.max_requests_per_second);
  const [methods, setMethods] = useState<string[]>(program.allowed_methods);
  const [headers, setHeaders] = useState(headersToText(program.extra_headers));
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  useEffect(() => {
    setActive(program.is_active);
    setRps(program.max_requests_per_second);
    setMethods(program.allowed_methods);
    setHeaders(headersToText(program.extra_headers));
  }, [program]);

  function toggle(m: string) {
    setMethods((cur) => (cur.includes(m) ? cur.filter((x) => x !== m) : [...cur, m]));
  }

  async function save() {
    setError(null);
    setMessage(null);
    let extra_headers: Record<string, string>;
    try {
      extra_headers = textToHeaders(headers);
    } catch (err) {
      setError((err as Error).message);
      return;
    }
    try {
      const updated = await api.updateProgram(program.id, {
        is_active: active,
        max_requests_per_second: rps,
        allowed_methods: methods,
        extra_headers,
      });
      setMessage(`Saved. Effective limit: ${updated.max_requests_per_second} req/s.`);
      onSaved();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <h2 className="mb-3 text-sm font-semibold text-white">Testing policy</h2>
      <div className="space-y-3 text-sm">
        <label className="flex items-center gap-2 text-slate-300">
          <input type="checkbox" checked={active} onChange={(e) => setActive(e.target.checked)} />
          Program active (inactive = everything blocked)
        </label>
        <label className="block text-xs text-slate-400">
          Max requests / second per host
          <input
            className={input}
            type="number"
            min={0.1}
            max={20}
            step={0.1}
            value={rps}
            onChange={(e) => setRps(Number(e.target.value))}
          />
        </label>
        <div>
          <div className="mb-1 text-xs text-slate-400">Allowed HTTP methods</div>
          <div className="flex flex-wrap gap-3">
            {METHODS.map((m) => (
              <label key={m} className="flex items-center gap-1 font-mono text-xs text-slate-300">
                <input type="checkbox" checked={methods.includes(m)} onChange={() => toggle(m)} />
                {m}
              </label>
            ))}
          </div>
          <p className="mt-1 text-xs text-slate-500">PUT, PATCH, DELETE, TRACE and CONNECT are always blocked.</p>
        </div>
        <label className="block text-xs text-slate-400">
          Required request headers (one per line, e.g. <span className="font-mono">X-Bug-Bounty: your-username</span>)
          <textarea
            className={`${input} h-16 font-mono text-xs`}
            value={headers}
            onChange={(e) => setHeaders(e.target.value)}
            placeholder="X-Bug-Bounty: your-username"
          />
        </label>
        {error && <ErrorBox message={error} />}
        {message && <p className="text-accent text-xs">{message}</p>}
        <button onClick={save} disabled={methods.length === 0} className={`${button} bg-ink-600 w-full text-white`}>
          Save policy
        </button>
      </div>
    </Card>
  );
}

function headersToText(h: Record<string, string> | undefined): string {
  return Object.entries(h ?? {})
    .map(([k, v]) => `${k}: ${v}`)
    .join("\n");
}

function textToHeaders(text: string): Record<string, string> {
  const out: Record<string, string> = {};
  for (const line of text.split("\n")) {
    if (!line.trim()) continue;
    const idx = line.indexOf(":");
    if (idx < 1) throw new Error(`Header line must look like "Name: value": ${line}`);
    out[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
  }
  return out;
}
