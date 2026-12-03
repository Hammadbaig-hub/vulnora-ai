import type { ReactNode } from "react";

export function PageTitle({ title, subtitle }: { title: string; subtitle?: string }) {
  return (
    <div className="mb-6">
      <h1 className="text-xl font-semibold text-white">{title}</h1>
      {subtitle && <p className="mt-1 text-sm text-slate-400">{subtitle}</p>}
    </div>
  );
}

export function Card({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <div className={`border-ink-700 bg-ink-900 rounded-lg border p-4 ${className}`}>{children}</div>;
}

type Tone = "default" | "good" | "bad" | "warn";
const TONES: Record<Tone, string> = {
  default: "text-white",
  good: "text-accent",
  bad: "text-danger",
  warn: "text-warn",
};

export function StatCard({ label, value, tone = "default" }: { label: string; value: number | string; tone?: Tone }) {
  return (
    <Card>
      <div className="text-xs tracking-wide text-slate-500 uppercase">{label}</div>
      <div className={`mt-2 font-mono text-3xl font-semibold ${TONES[tone]}`}>{value}</div>
    </Card>
  );
}

export function ErrorBox({ message }: { message: string }) {
  return (
    <div className="border-danger/40 bg-danger/10 text-danger rounded-md border px-4 py-3 text-sm">{message}</div>
  );
}

export function DecisionBadge({ decision }: { decision: string }) {
  const style =
    decision === "blocked"
      ? "bg-danger/15 text-danger"
      : decision === "allowed"
        ? "bg-accent/15 text-accent"
        : "bg-ink-700 text-slate-300";
  return <span className={`rounded px-2 py-0.5 font-mono text-xs ${style}`}>{decision}</span>;
}
