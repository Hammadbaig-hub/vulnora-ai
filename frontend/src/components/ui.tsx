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

export const inputClass =
  "w-full rounded-md border border-ink-600 bg-ink-800 px-3 py-2 text-sm text-slate-100 outline-none focus:border-accent";

const SEVERITY_STYLE: Record<string, string> = {
  critical: "bg-danger text-white",
  high: "bg-danger/20 text-danger",
  medium: "bg-warn/20 text-warn",
  low: "bg-sky-500/15 text-sky-300",
  info: "bg-ink-600 text-slate-300",
};

export function SeverityBadge({ severity }: { severity: string }) {
  return (
    <span className={`rounded px-2 py-0.5 font-mono text-[11px] uppercase ${SEVERITY_STYLE[severity] ?? SEVERITY_STYLE.info}`}>
      {severity}
    </span>
  );
}

const STATUS_STYLE: Record<string, string> = {
  potential: "bg-warn/15 text-warn",
  confirmed: "bg-danger/15 text-danger",
  reported: "bg-accent/15 text-accent",
  false_positive: "bg-ink-600 text-slate-400 line-through",
  duplicate: "bg-ink-600 text-slate-400",
  draft: "bg-ink-600 text-slate-300",
  ready: "bg-warn/15 text-warn",
  submitted: "bg-accent/15 text-accent",
};

export function StatusBadge({ status }: { status: string }) {
  return (
    <span className={`rounded px-2 py-0.5 font-mono text-[11px] ${STATUS_STYLE[status] ?? "bg-ink-600 text-slate-300"}`}>
      {status.replace("_", " ")}
    </span>
  );
}

export function Button({
  children,
  onClick,
  disabled,
  tone = "primary",
  type = "button",
  className = "",
}: {
  children: ReactNode;
  onClick?: () => void;
  disabled?: boolean;
  tone?: "primary" | "secondary" | "danger";
  type?: "button" | "submit";
  className?: string;
}) {
  const tones = {
    primary: "bg-accent text-ink-950 font-semibold",
    secondary: "bg-ink-700 text-slate-200 hover:bg-ink-600",
    danger: "border border-danger/60 text-danger hover:bg-danger/10",
  };
  return (
    <button
      type={type}
      onClick={onClick}
      disabled={disabled}
      className={`rounded-md px-3 py-1.5 text-sm disabled:opacity-50 ${tones[tone]} ${className}`}
    >
      {children}
    </button>
  );
}
