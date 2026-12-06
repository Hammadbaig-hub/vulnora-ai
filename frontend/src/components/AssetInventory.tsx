import { Fragment, useMemo, useState, type FormEvent } from "react";
import { api, type Asset, type AssetImportResult } from "../api/client";
import { Button, Card, ErrorBox, Loading, StatusBadge, inputClass } from "./ui";

// Asset inventory: approved imported data + recon results, with scope status for every asset.
export default function AssetInventory({
  programId,
  assets,
  loading,
  error,
  onChanged,
}: {
  programId: number;
  assets: Asset[] | null;
  loading: boolean;
  error: string | null;
  onChanged: () => void;
}) {
  const [scope, setScope] = useState<"in" | "out" | "all">("in");
  const [verification, setVerification] = useState("");
  const [search, setSearch] = useState("");
  const [importing, setImporting] = useState(false);
  const [expanded, setExpanded] = useState<number | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  const all = assets ?? [];
  const rows = useMemo(
    () =>
      all.filter(
        (a) =>
          (scope === "all" || (scope === "in" ? a.in_scope : !a.in_scope)) &&
          (!verification || a.verification_status === verification) &&
          (!search || a.host.includes(search.toLowerCase())),
      ),
    [all, scope, verification, search],
  );
  const outCount = all.filter((a) => !a.in_scope).length;

  async function exclude(a: Asset) {
    if (!window.confirm(`Exclude ${a.host}? An out-of-scope rule is added, so it can never be tested or analysed.`)) return;
    setActionError(null);
    try {
      await api.excludeAsset(programId, a.id);
      onChanged();
    } catch (err) {
      setActionError((err as Error).message);
    }
  }

  return (
    <Card className="overflow-x-auto">
      <div className="mb-3 flex flex-wrap items-center gap-3">
        <h2 className="text-sm font-semibold text-white">Asset inventory ({all.length})</h2>
        <span className="text-xs text-slate-500">{outCount} out of scope — recorded only, never contacted</span>
        <div className="ml-auto flex gap-2">
          <Button tone="secondary" onClick={() => setImporting((v) => !v)}>
            {importing ? "Close import" : "Import assets"}
          </Button>
          <a className="bg-ink-700 rounded-md px-3 py-1.5 text-sm text-slate-200 hover:bg-ink-600" href={api.assetsExportUrl(programId)}>
            Export CSV
          </a>
        </div>
      </div>
      {importing && <ImportAssets programId={programId} onDone={onChanged} />}
      <div className="mb-3 flex flex-wrap gap-2">
        {(["in", "out", "all"] as const).map((s) => (
          <button
            key={s}
            onClick={() => setScope(s)}
            className={`rounded px-2 py-1 text-xs ${scope === s ? "bg-accent text-ink-950" : "bg-ink-700 text-slate-300"}`}
          >
            {s === "in" ? "In scope" : s === "out" ? "Out of scope / excluded" : "All"}
          </button>
        ))}
        <select className={`${inputClass} w-40 py-1 text-xs`} value={verification} onChange={(e) => setVerification(e.target.value)} aria-label="Verification filter">
          <option value="">Any verification</option>
          <option value="unverified">Unverified</option>
          <option value="verified">Verified</option>
          <option value="unreachable">Unreachable</option>
        </select>
        <input className={`${inputClass} w-48 py-1 text-xs`} placeholder="Filter hosts…" value={search} onChange={(e) => setSearch(e.target.value)} aria-label="Filter hosts" />
      </div>
      {error && <ErrorBox message={error} />}
      {actionError && <ErrorBox message={actionError} />}
      {loading && !assets && <Loading />}
      {assets && rows.length === 0 && (
        <p className="text-sm text-slate-500">No assets match. Import an approved host/URL list or run a recon scan.</p>
      )}
      {rows.length > 0 && (
        <table className="w-full text-left text-sm">
          <thead className="text-xs text-slate-500 uppercase">
            <tr>
              <th className="pb-2">Host</th>
              <th className="pb-2">Scope</th>
              <th className="pb-2">Verification</th>
              <th className="pb-2">Status</th>
              <th className="pb-2">Title</th>
              <th className="pb-2">Technologies</th>
              <th className="pb-2">Source</th>
              <th className="pb-2" />
            </tr>
          </thead>
          <tbody className="divide-ink-700 divide-y">
            {rows.map((a) => (
              <Fragment key={a.id}>
                <tr className={a.in_scope ? "" : "opacity-60"}>
                  <td className="py-2 font-mono text-xs break-all text-slate-100">{a.host}</td>
                  <td className="py-2">
                    <span
                      title={a.scope_reason ?? ""}
                      className={`rounded px-2 py-0.5 font-mono text-[11px] ${a.in_scope ? "bg-accent/15 text-accent" : "bg-danger/15 text-danger"}`}
                    >
                      {a.in_scope ? "in" : a.scope_reason?.includes("out-of-scope") ? "excluded" : "out"}
                    </span>
                  </td>
                  <td className="py-2">
                    <StatusBadge status={a.verification_status} />
                  </td>
                  <td className="py-2 font-mono text-xs text-slate-300">{a.http_status ?? "—"}</td>
                  <td className="max-w-56 truncate py-2 text-slate-300" title={a.title ?? ""}>
                    {a.title ?? ""}
                  </td>
                  <td className="py-2">
                    <div className="flex flex-wrap gap-1">
                      {a.technologies.map((t) => (
                        <span key={t} className="bg-ink-700 rounded px-1.5 py-0.5 text-[11px] text-slate-300">
                          {t}
                        </span>
                      ))}
                    </div>
                  </td>
                  <td className="py-2 text-xs text-slate-500" title={`discovered ${new Date(a.discovered_at).toLocaleString()}`}>
                    {a.source}
                  </td>
                  <td className="space-x-2 py-2 text-right text-xs whitespace-nowrap">
                    <button className="text-slate-300 hover:underline" onClick={() => setExpanded(expanded === a.id ? null : a.id)}>
                      History ({a.history.length})
                    </button>
                    {a.in_scope && (
                      <button className="text-danger hover:underline" onClick={() => exclude(a)}>
                        Exclude
                      </button>
                    )}
                  </td>
                </tr>
                {expanded === a.id && (
                  <tr>
                    <td colSpan={8} className="bg-ink-950 p-2">
                      <ul className="space-y-1 font-mono text-[11px] text-slate-400">
                        {a.history.length === 0 && <li>No recorded changes.</li>}
                        {[...a.history].reverse().map((h, i) => (
                          <li key={i}>
                            {new Date(h.at).toLocaleString()} · {h.source} ·{" "}
                            {Object.entries(h.changes)
                              .map(([k, [o, n]]) => `${k}: ${JSON.stringify(o)} → ${JSON.stringify(n)}`)
                              .join("; ")}
                          </li>
                        ))}
                      </ul>
                    </td>
                  </tr>
                )}
              </Fragment>
            ))}
          </tbody>
        </table>
      )}
    </Card>
  );
}

function ImportAssets({ programId, onDone }: { programId: number; onDone: () => void }) {
  const [content, setContent] = useState("");
  const [format, setFormat] = useState("auto");
  const [label, setLabel] = useState("manual");
  const [result, setResult] = useState<AssetImportResult | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function submit(e: FormEvent) {
    e.preventDefault();
    setBusy(true);
    setError(null);
    setResult(null);
    try {
      setResult(await api.importAssets(programId, content, format, label));
      onDone();
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setBusy(false);
    }
  }

  return (
    <form onSubmit={submit} className="border-ink-700 mb-4 space-y-2 rounded-md border p-3">
      <p className="text-xs text-slate-500">
        Import hosts / URLs you collected yourself or that the program approved. One per line, a CSV (host, url, title,
        technologies, status, web_server) or JSON. Nothing is contacted; every entry is scope-checked and de-duplicated.
      </p>
      <textarea
        className={`${inputClass} h-28 font-mono text-xs`}
        value={content}
        onChange={(e) => setContent(e.target.value)}
        placeholder={"app.example.com\nhttps://api.example.com/v1/users?id=1"}
        aria-label="Asset data"
        required
      />
      <div className="flex flex-wrap items-center gap-3">
        <select className={`${inputClass} w-32`} value={format} onChange={(e) => setFormat(e.target.value)} aria-label="Asset format">
          <option value="auto">Auto-detect</option>
          <option value="text">Text</option>
          <option value="csv">CSV</option>
          <option value="json">JSON</option>
        </select>
        <input
          className={`${inputClass} w-40`}
          value={label}
          onChange={(e) => setLabel(e.target.value)}
          pattern="[A-Za-z0-9_.\-]{1,40}"
          aria-label="Source label"
          title="Source label (letters, digits, . _ -)"
        />
        <input
          type="file"
          accept=".txt,.csv,.json"
          className="text-xs text-slate-300"
          aria-label="Asset file"
          onChange={async (e) => {
            const file = e.target.files?.[0];
            if (file) setContent(await file.text());
          }}
        />
        <Button type="submit" disabled={busy}>
          {busy ? "Importing…" : "Import"}
        </Button>
      </div>
      {error && <ErrorBox message={error} />}
      {result && (
        <div className="text-xs text-slate-300">
          {result.format}: {result.assets_created} new, {result.assets_updated} updated, {result.assets_unchanged} unchanged,{" "}
          {result.endpoints_created} URL(s) · <span className="text-accent">{result.in_scope} in scope</span> ·{" "}
          <span className="text-danger">{result.out_of_scope} out of scope</span>
          {result.errors.length > 0 && (
            <ul className="text-warn mt-1 list-disc pl-5">
              {result.errors.slice(0, 20).map((er, i) => (
                <li key={i}>{er}</li>
              ))}
            </ul>
          )}
        </div>
      )}
    </form>
  );
}
