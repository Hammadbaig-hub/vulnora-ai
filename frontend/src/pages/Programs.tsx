import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, type Platform, type Program } from "../api/client";
import { PLATFORM_LABELS, platformProgramUrl } from "../api/labels";
import { useAsync } from "../api/useAsync";
import { Button, Card, ErrorBox, Loading, PageTitle, inputClass } from "../components/ui";

const HANDLE_HINT: Record<string, string> = {
  hackerone: "e.g. acme for hackerone.com/acme",
  bugcrowd: "e.g. acme for bugcrowd.com/acme",
  custom: "optional internal identifier",
};

export default function Programs() {
  const [showArchived, setShowArchived] = useState(false);
  const programs = useAsync(() => api.listPrograms(showArchived), [showArchived]);
  const [description, setDescription] = useState("");
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState<Platform>("hackerone");
  const [handle, setHandle] = useState("");
  const [url, setUrl] = useState("");
  const [rps, setRps] = useState(2);
  const [notes, setNotes] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);
  const [editing, setEditing] = useState<number | null>(null);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      await api.createProgram({
        name,
        platform,
        program_url: url || platformProgramUrl(platform, handle) || undefined,
        policy_notes: notes || undefined,
        max_requests_per_second: rps,
        platform_handle: handle || undefined,
        description: description || undefined,
      });
      setDescription("");
      setName("");
      setUrl("");
      setNotes("");
      setHandle("");
      programs.reload();
    } catch (err) {
      setFormError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function onDelete(id: number, programName: string) {
    if (!window.confirm(`Delete "${programName}" and all its data (scope, assets, findings, evidence, reports)? This cannot be undone.`)) return;
    try {
      await api.deleteProgram(id);
      programs.reload();
    } catch (err) {
      setFormError((err as Error).message);
    }
  }

  return (
    <>
      <PageTitle
        title="Bug Bounty Programs"
        subtitle="Add the programs you are authorized to test, then define their scope."
      />

      <div className="grid gap-6 lg:grid-cols-[360px_1fr]">
        <Card>
          <h2 className="mb-4 text-sm font-semibold text-white">New program</h2>
          <form onSubmit={onSubmit} className="space-y-3">
            <label className="block text-xs text-slate-400">
              Name
              <input className={inputClass} value={name} onChange={(e) => setName(e.target.value)} required minLength={2} />
            </label>
            <label className="block text-xs text-slate-400">
              Platform
              <select className={inputClass} value={platform} onChange={(e) => setPlatform(e.target.value as Platform)}>
                <option value="hackerone">HackerOne</option>
                <option value="bugcrowd">Bugcrowd</option>
                <option value="custom">Custom / private</option>
              </select>
            </label>
            <label className="block text-xs text-slate-400">
              Program handle ({HANDLE_HINT[platform]})
              <input
                className={inputClass}
                value={handle}
                pattern="[A-Za-z0-9_.\-]{1,200}"
                onChange={(e) => setHandle(e.target.value)}
              />
            </label>
            <label className="block text-xs text-slate-400">
              Program URL (optional; filled from the handle if empty)
              <input className={inputClass} type="url" value={url} onChange={(e) => setUrl(e.target.value)} />
            </label>
            <label className="block text-xs text-slate-400">
              Description
              <textarea className={`${inputClass} h-16`} value={description} onChange={(e) => setDescription(e.target.value)} />
            </label>
            <label className="block text-xs text-slate-400">
              Max requests / second
              <input
                className={inputClass}
                type="number"
                min={0.1}
                max={20}
                step={0.1}
                value={rps}
                onChange={(e) => setRps(Number(e.target.value))}
              />
            </label>
            <label className="block text-xs text-slate-400">
              Policy notes (paste program rules)
              <textarea className={`${inputClass} h-24`} value={notes} onChange={(e) => setNotes(e.target.value)} />
            </label>
            {formError && <ErrorBox message={formError} />}
            <button
              type="submit"
              disabled={saving}
              className="bg-accent text-ink-950 w-full rounded-md px-3 py-2 text-sm font-semibold disabled:opacity-50"
            >
              {saving ? "Saving…" : "Add program"}
            </button>
            <p className="text-xs text-slate-500">
              Next: add scope rules. Required headers (e.g. a researcher header) and allowed methods are set in the
              Scope Manager.
            </p>
          </form>
        </Card>

        <div className="space-y-3">
          <label className="flex items-center gap-2 text-xs text-slate-400">
            <input type="checkbox" checked={showArchived} onChange={(e) => setShowArchived(e.target.checked)} />
            Show archived programs
          </label>
          {programs.error && <ErrorBox message={programs.error} />}
          {programs.loading && !programs.data && <Loading />}
          {programs.data?.length === 0 && (
            <Card>
              <p className="text-sm text-slate-500">No programs yet.</p>
            </Card>
          )}
          {programs.data?.map((p) =>
            editing === p.id ? (
              <EditProgram
                key={p.id}
                program={p}
                onDone={() => {
                  setEditing(null);
                  programs.reload();
                }}
              />
            ) : (
              <ProgramCard
                key={p.id}
                program={p}
                onEdit={() => setEditing(p.id)}
                onDelete={() => onDelete(p.id, p.name)}
                onArchive={async () => {
                  const msg = p.archived
                    ? `Unarchive "${p.name}"? It stays inactive until you activate it.`
                    : `Archive "${p.name}"? It is hidden and all testing is blocked; its data is kept.`;
                  if (!window.confirm(msg)) return;
                  try {
                    await (p.archived ? api.unarchiveProgram(p.id) : api.archiveProgram(p.id));
                    programs.reload();
                  } catch (err) {
                    setFormError((err as Error).message);
                  }
                }}
              />
            ),
          )}
        </div>
      </div>
    </>
  );
}

function ProgramCard({
  program: p,
  onEdit,
  onDelete,
  onArchive,
}: {
  program: Program;
  onEdit: () => void;
  onDelete: () => void;
  onArchive: () => void;
}) {
  const summary = useAsync(() => api.programSummary(p.id), [p.id]);
  const s = summary.data;
  return (
    <Card>
      <div className="flex flex-wrap items-center gap-2">
        <h3 className="text-base font-semibold text-white">{p.name}</h3>
        <span className="bg-ink-700 rounded px-2 py-0.5 text-xs text-slate-300">{PLATFORM_LABELS[p.platform]}</span>
        {p.platform_handle && <span className="font-mono text-xs text-slate-500">@{p.platform_handle}</span>}
        {p.archived && <span className="bg-ink-600 rounded px-2 py-0.5 text-xs text-slate-300">archived</span>}
        {!p.is_active && !p.archived && <span className="bg-warn/15 text-warn rounded px-2 py-0.5 text-xs">inactive</span>}
        <span className="ml-auto font-mono text-xs text-slate-400">{p.max_requests_per_second} req/s</span>
      </div>
      {p.program_url && (
        <a href={p.program_url} target="_blank" rel="noreferrer noopener" className="text-accent mt-1 block text-xs break-all hover:underline">
          {p.program_url}
        </a>
      )}
      {p.description && <p className="mt-2 text-sm whitespace-pre-wrap text-slate-300">{p.description}</p>}
      {s && (
        <div className="mt-3 flex flex-wrap gap-x-4 gap-y-1 font-mono text-xs text-slate-400">
          <span className={s.in_scope_rules ? "" : "text-danger"}>
            scope rules {s.scope_rules} ({s.in_scope_rules} in)
          </span>
          <span>assets {s.in_scope_assets}/{s.assets}</span>
          <span>live {s.live_assets}</span>
          <span>endpoints {s.endpoints}</span>
          <span>scans {s.scans}</span>
          <span>findings {s.findings_open} open / {s.findings}</span>
          <span>reports {s.reports}</span>
        </div>
      )}
      <div className="mt-3 flex flex-wrap gap-3 text-xs">
        <Link to={`/scope?program=${p.id}`} className="text-accent hover:underline">
          Scope
        </Link>
        <Link to={`/recon?program=${p.id}`} className="text-accent hover:underline">
          Recon & testing
        </Link>
        <Link to={`/findings?program=${p.id}`} className="text-accent hover:underline">
          Findings
        </Link>
        <button onClick={onEdit} className="text-slate-300 hover:underline">
          Edit
        </button>
        <button onClick={onArchive} className="text-slate-300 hover:underline">
          {p.archived ? "Unarchive" : "Archive"}
        </button>
        <button onClick={onDelete} className="text-danger ml-auto hover:underline">
          Delete
        </button>
      </div>
    </Card>
  );
}

function EditProgram({ program, onDone }: { program: Program; onDone: () => void }) {
  const [form, setForm] = useState({
    name: program.name,
    platform: program.platform,
    platform_handle: program.platform_handle ?? "",
    program_url: program.program_url ?? "",
    max_requests_per_second: program.max_requests_per_second,
    policy_notes: program.policy_notes ?? "",
    description: program.description ?? "",
    is_active: program.is_active,
  });
  const [error, setError] = useState<string | null>(null);

  async function save(e: FormEvent) {
    e.preventDefault();
    setError(null);
    try {
      await api.updateProgram(program.id, {
        name: form.name,
        platform: form.platform,
        platform_handle: form.platform_handle || null,
        program_url: form.program_url || null,
        max_requests_per_second: form.max_requests_per_second,
        policy_notes: form.policy_notes || null,
        description: form.description || null,
        is_active: form.is_active,
      });
      onDone();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  return (
    <Card>
      <form onSubmit={save} className="grid gap-3 md:grid-cols-2">
        <label className="text-xs text-slate-400">
          Name
          <input className={inputClass} value={form.name} required minLength={2} onChange={(e) => setForm({ ...form, name: e.target.value })} />
        </label>
        <label className="text-xs text-slate-400">
          Platform
          <select className={inputClass} value={form.platform} onChange={(e) => setForm({ ...form, platform: e.target.value as Platform })}>
            <option value="hackerone">HackerOne</option>
            <option value="bugcrowd">Bugcrowd</option>
            <option value="custom">Custom / private</option>
          </select>
        </label>
        <label className="text-xs text-slate-400">
          Program handle
          <input className={inputClass} value={form.platform_handle} onChange={(e) => setForm({ ...form, platform_handle: e.target.value })} />
        </label>
        <label className="text-xs text-slate-400">
          Program URL
          <input className={inputClass} type="url" value={form.program_url} onChange={(e) => setForm({ ...form, program_url: e.target.value })} />
        </label>
        <label className="text-xs text-slate-400">
          Max requests / second
          <input
            className={inputClass}
            type="number"
            min={0.1}
            max={20}
            step={0.1}
            value={form.max_requests_per_second}
            onChange={(e) => setForm({ ...form, max_requests_per_second: Number(e.target.value) })}
          />
        </label>
        <label className="flex items-center gap-2 text-sm text-slate-300">
          <input type="checkbox" checked={form.is_active} onChange={(e) => setForm({ ...form, is_active: e.target.checked })} />
          Active (inactive programs block all testing)
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">
          Description
          <textarea className={`${inputClass} h-16`} value={form.description} onChange={(e) => setForm({ ...form, description: e.target.value })} />
        </label>
        <label className="text-xs text-slate-400 md:col-span-2">
          Policy notes
          <textarea className={`${inputClass} h-24`} value={form.policy_notes} onChange={(e) => setForm({ ...form, policy_notes: e.target.value })} />
        </label>
        {error && (
          <div className="md:col-span-2">
            <ErrorBox message={error} />
          </div>
        )}
        <div className="flex gap-2 md:col-span-2">
          <Button type="submit">Save</Button>
          <Button tone="secondary" onClick={onDone}>
            Cancel
          </Button>
        </div>
      </form>
    </Card>
  );
}
