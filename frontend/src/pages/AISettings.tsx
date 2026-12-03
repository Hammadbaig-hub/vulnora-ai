import { useEffect, useState } from "react";
import { api, type AIProvider, type AITestResult } from "../api/client";
import { useAsync } from "../api/useAsync";
import { Card, ErrorBox, PageTitle } from "../components/ui";

const input =
  "w-full rounded-md border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-slate-100 outline-none focus:border-accent";

const PRESETS: Record<AIProvider, { base_url: string; model: string; help: string }> = {
  none: {
    base_url: "http://localhost:11434",
    model: "llama3.2:3b",
    help: "No model. The built-in rule-based analyst is used. Works offline, nothing is sent anywhere.",
  },
  ollama: {
    base_url: "http://localhost:11434",
    model: "llama3.2:3b",
    help: "Free local models via Ollama. Data stays on this computer.",
  },
  openai_compatible: {
    base_url: "http://localhost:1234/v1",
    model: "local-model",
    help: "Any server with an OpenAI-style API: LM Studio, llama.cpp server, vLLM, LocalAI, or a hosted service.",
  },
};

export default function AISettings() {
  const settings = useAsync(api.aiSettings);
  const [provider, setProvider] = useState<AIProvider>("none");
  const [baseUrl, setBaseUrl] = useState("");
  const [model, setModel] = useState("");
  const [apiKey, setApiKey] = useState("");
  const [saved, setSaved] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [test, setTest] = useState<AITestResult | null>(null);
  const [testing, setTesting] = useState(false);

  useEffect(() => {
    if (!settings.data) return;
    setProvider(settings.data.provider);
    setBaseUrl(settings.data.base_url);
    setModel(settings.data.model);
  }, [settings.data]);

  const isLocal = (() => {
    try {
      const host = new URL(baseUrl).hostname;
      return ["localhost", "127.0.0.1", "::1", "[::1]", "0.0.0.0"].includes(host) || host.endsWith(".localhost");
    } catch {
      return true;
    }
  })();

  function choose(p: AIProvider) {
    setProvider(p);
    if (p !== settings.data?.provider) {
      setBaseUrl(PRESETS[p].base_url);
      setModel(PRESETS[p].model);
    }
    setTest(null);
  }

  async function save(clearKey = false) {
    setError(null);
    setSaved(null);
    setTest(null);
    if (provider !== "none" && !isLocal) {
      const ok = window.confirm(
        "This AI server is not on your computer. Redacted recon data (URLs, page titles, technologies) " +
          "will be sent to it. Continue?",
      );
      if (!ok) return;
    }
    try {
      await api.saveAISettings({
        provider,
        base_url: baseUrl,
        model,
        api_key: apiKey || undefined,
        clear_api_key: clearKey,
      });
      setApiKey("");
      setSaved("Saved.");
      settings.reload();
    } catch (err) {
      setError((err as Error).message);
    }
  }

  async function runTest() {
    setTesting(true);
    setTest(null);
    try {
      setTest(await api.testAI());
    } catch (err) {
      setError((err as Error).message);
    } finally {
      setTesting(false);
    }
  }

  return (
    <>
      <PageTitle
        title="AI Settings"
        subtitle="Choose which AI model reviews your recon data. Everything works without one."
      />
      {settings.error && <ErrorBox message={settings.error} />}
      <div className="grid gap-6 xl:grid-cols-[1fr_420px]">
        <Card>
          <div className="space-y-4">
            <div className="grid gap-2 sm:grid-cols-3">
              {(Object.keys(PRESETS) as AIProvider[]).map((p) => (
                <button
                  key={p}
                  onClick={() => choose(p)}
                  className={`rounded-md border px-3 py-3 text-left text-sm ${
                    provider === p ? "border-accent bg-accent/10 text-white" : "border-ink-600 text-slate-300"
                  }`}
                >
                  <div className="font-semibold">
                    {p === "none" ? "Rules only" : p === "ollama" ? "Ollama (local)" : "OpenAI-compatible"}
                  </div>
                </button>
              ))}
            </div>
            <p className="text-xs text-slate-400">{PRESETS[provider].help}</p>

            {provider !== "none" && (
              <>
                <label className="block text-xs text-slate-400">
                  Server URL
                  <input className={input} value={baseUrl} onChange={(e) => setBaseUrl(e.target.value)} />
                </label>
                <label className="block text-xs text-slate-400">
                  Model name
                  <input className={input} value={model} onChange={(e) => setModel(e.target.value)} />
                </label>
                {provider === "openai_compatible" && (
                  <label className="block text-xs text-slate-400">
                    API key (optional for local servers)
                    <input
                      className={input}
                      type="password"
                      autoComplete="off"
                      placeholder={settings.data?.api_key_set ? `saved (${settings.data.api_key_hint})` : ""}
                      value={apiKey}
                      onChange={(e) => setApiKey(e.target.value)}
                    />
                  </label>
                )}
                {!isLocal && (
                  <div className="border-warn/40 bg-warn/10 text-warn rounded-md border px-3 py-2 text-xs">
                    This server is not on your computer. Redacted recon data will be sent to it. Make sure the
                    program's rules allow sharing data with third-party services.
                  </div>
                )}
              </>
            )}
            {error && <ErrorBox message={error} />}
            {saved && <p className="text-accent text-xs">{saved}</p>}
            <div className="flex flex-wrap gap-2">
              <button
                onClick={() => save()}
                className="bg-accent text-ink-950 rounded-md px-4 py-2 text-sm font-semibold"
              >
                Save
              </button>
              <button
                onClick={runTest}
                disabled={testing}
                className="bg-ink-600 rounded-md px-4 py-2 text-sm font-semibold text-white disabled:opacity-50"
              >
                {testing ? "Testing… (first run can take a minute)" : "Test connection"}
              </button>
              {settings.data?.api_key_set && provider === "openai_compatible" && (
                <button onClick={() => save(true)} className="text-danger text-xs hover:underline">
                  Remove saved API key
                </button>
              )}
            </div>
            {test && (
              <div
                className={`rounded-md border px-3 py-2 text-sm ${
                  test.ok ? "border-accent/40 bg-accent/10 text-accent" : "border-danger/40 bg-danger/10 text-danger"
                }`}
              >
                <div className="font-semibold">{test.ok ? "Working" : "Not working"}</div>
                <div className="mt-1 text-slate-300">{test.message}</div>
                {test.latency_ms > 0 && <div className="mt-1 text-xs text-slate-400">{test.latency_ms} ms</div>}
                {test.models.length > 0 && (
                  <div className="mt-1 text-xs text-slate-400">Available models: {test.models.join(", ")}</div>
                )}
              </div>
            )}
            <p className="text-xs text-slate-500">Test connection uses the saved settings. Save first.</p>
          </div>
        </Card>

        <Card>
          <h2 className="mb-2 text-sm font-semibold text-white">Install a free local model (Kali)</h2>
          <ol className="list-decimal space-y-3 pl-5 text-xs text-slate-300">
            <li>
              Install Ollama:
              <pre className="bg-ink-950 mt-1 overflow-x-auto rounded p-2 font-mono">sudo apt install -y ollama</pre>
              <span className="text-slate-500">
                If apt has no package, use the official installer from ollama.com.
              </span>
            </li>
            <li>
              Download a small model (about 2 GB):
              <pre className="bg-ink-950 mt-1 overflow-x-auto rounded p-2 font-mono">ollama pull llama3.2:3b</pre>
            </li>
            <li>Choose "Ollama (local)" here, Save, then Test connection.</li>
          </ol>
          <h3 className="mt-4 mb-1 text-xs font-semibold text-white">What is sent to the model</h3>
          <p className="text-xs text-slate-400">
            Only in-scope URLs, page titles, technologies and rule-based leads, with tokens, passwords, keys,
            emails and card numbers removed. The model can only suggest; it cannot send requests. Its answer is
            checked: unknown or out-of-scope URLs and destructive suggestions are dropped.
          </p>
        </Card>
      </div>
    </>
  );
}
