import { useState, type FormEvent } from "react";
import { Link } from "react-router";
import { api, type Platform } from "../api/client";
import { useAsync } from "../api/useAsync";
import { Card, ErrorBox, PageTitle } from "../components/ui";

const inputClass =
  "w-full rounded-md border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-slate-100 outline-none focus:border-accent";

export default function Programs() {
  const programs = useAsync(api.listPrograms);
  const [name, setName] = useState("");
  const [platform, setPlatform] = useState<Platform>("hackerone");
  const [url, setUrl] = useState("");
  const [rps, setRps] = useState(2);
  const [notes, setNotes] = useState("");
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  async function onSubmit(e: FormEvent) {
    e.preventDefault();
    setSaving(true);
    setFormError(null);
    try {
      await api.createProgram({
        name,
        platform,
        program_url: url || undefined,
        policy_notes: notes || undefined,
        max_requests_per_second: rps,
      });
      setName("");
      setUrl("");
      setNotes("");
      programs.reload();
    } catch (err) {
      setFormError((err as Error).message);
    } finally {
      setSaving(false);
    }
  }

  async function onDelete(id: number, programName: string) {
    if (!window.confirm(`Delete "${programName}" and all its data? This cannot be undone.`)) return;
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
              Program URL (optional)
              <input className={inputClass} type="url" value={url} onChange={(e) => setUrl(e.target.value)} />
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
          </form>
        </Card>

        <Card className="overflow-x-auto">
          {programs.error && <ErrorBox message={programs.error} />}
          {programs.data?.length === 0 && <p className="text-sm text-slate-500">No programs yet.</p>}
          {!!programs.data?.length && (
            <table className="w-full text-left text-sm">
              <thead className="text-xs text-slate-500 uppercase">
                <tr>
                  <th className="pb-2">Name</th>
                  <th className="pb-2">Platform</th>
                  <th className="pb-2">Rate limit</th>
                  <th className="pb-2">Created</th>
                  <th className="pb-2" />
                </tr>
              </thead>
              <tbody className="divide-ink-700 divide-y">
                {programs.data.map((p) => (
                  <tr key={p.id}>
                    <td className="py-2 text-white">
                      {p.program_url ? (
                        <a href={p.program_url} target="_blank" rel="noreferrer" className="hover:text-accent">
                          {p.name}
                        </a>
                      ) : (
                        p.name
                      )}
                    </td>
                    <td className="py-2 text-slate-300">{p.platform}</td>
                    <td className="py-2 font-mono text-slate-300">{p.max_requests_per_second} rps</td>
                    <td className="py-2 text-slate-400">{new Date(p.created_at).toLocaleDateString()}</td>
                    <td className="space-x-3 py-2 text-right whitespace-nowrap">
                      <Link to={`/scope?program=${p.id}`} className="text-accent text-xs hover:underline">
                        Scope
                      </Link>
                      <button onClick={() => onDelete(p.id, p.name)} className="text-danger text-xs hover:underline">
                        Delete
                      </button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </Card>
      </div>
    </>
  );
}
