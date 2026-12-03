import { useState } from "react";
import { NavLink, Outlet } from "react-router";
import { api } from "../api/client";
import { useAsync } from "../api/useAsync";

const NAV = [
  { to: "/", label: "Dashboard", phase: 1 },
  { to: "/programs", label: "Programs", phase: 1 },
  { to: "/scope", label: "Scope Manager", phase: 1 },
  { to: "/recon", label: "Reconnaissance", phase: 1 },
  { to: "/ai", label: "AI Analysis", phase: 1 },
  { to: "/findings", label: "Findings", phase: 5 },
  { to: "/reports", label: "Reports", phase: 7 },
  { to: "/audit", label: "Audit Log", phase: 1 },
  { to: "/ai-settings", label: "AI Settings", phase: 1 },
];

function EmergencyStop() {
  const status = useAsync(api.scopeStatus);
  const [busy, setBusy] = useState(false);
  const stopped = status.data?.emergency_stop ?? false;

  async function toggle() {
    const message = stopped
      ? "Resume testing? Scope rules still apply."
      : "EMERGENCY STOP: block ALL outgoing testing traffic for every program?";
    if (!window.confirm(message)) return;
    setBusy(true);
    try {
      await api.setEmergencyStop(!stopped, "toggled from dashboard");
      status.reload();
    } finally {
      setBusy(false);
    }
  }

  if (!status.data) return null;
  return (
    <button
      onClick={toggle}
      disabled={busy}
      className={`rounded-md px-3 py-1.5 font-mono text-xs font-bold ${
        stopped ? "bg-danger animate-pulse text-white" : "border-danger/60 text-danger hover:bg-danger/10 border"
      }`}
    >
      {stopped ? "STOPPED · click to resume" : "EMERGENCY STOP"}
    </button>
  );
}

export default function Layout() {
  const health = useAsync(api.health);
  const online = health.data?.status === "ok";

  return (
    <div className="flex min-h-full flex-col md:flex-row">
      <aside className="border-ink-700 bg-ink-900 border-b md:w-60 md:shrink-0 md:border-r md:border-b-0">
        <div className="px-5 py-5">
          <div className="font-mono text-lg font-bold tracking-tight text-white">
            <span className="text-accent">&gt;_</span> AI Bug Hunter
          </div>
          <div className="mt-1 text-xs text-slate-500">Authorized testing only</div>
        </div>
        <nav className="flex gap-1 overflow-x-auto px-3 pb-3 md:flex-col md:overflow-visible">
          {NAV.map((item) => (
            <NavLink
              key={item.to}
              to={item.to}
              end={item.to === "/"}
              className={({ isActive }) =>
                `flex items-center justify-between rounded-md px-3 py-2 text-sm whitespace-nowrap transition ${
                  isActive ? "bg-ink-700 text-white" : "text-slate-400 hover:bg-ink-800 hover:text-slate-200"
                }`
              }
            >
              {item.label}
              {item.phase > 1 && <span className="ml-2 text-[10px] text-slate-600">P{item.phase}</span>}
            </NavLink>
          ))}
        </nav>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <header className="border-ink-700 flex flex-wrap items-center justify-end gap-3 border-b px-6 py-3 text-xs">
          {online && <EmergencyStop />}
          <span className={`h-2 w-2 rounded-full ${online ? "bg-accent" : "bg-danger"}`} />
          <span className="text-slate-400">
            {health.loading
              ? "Checking backend…"
              : online
                ? `Backend online · v${health.data?.version} · AI: ${health.data?.ai_provider}`
                : "Backend offline"}
          </span>
        </header>
        <main className="flex-1 p-4 md:p-6">
          <Outlet />
        </main>
      </div>
    </div>
  );
}
