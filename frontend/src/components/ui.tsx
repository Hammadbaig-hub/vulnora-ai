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
  new: "bg-sky-500/15 text-sky-300",
  needs_review: "bg-violet-500/15 text-violet-300",
  potential: "bg-warn/15 text-warn",
  confirmed: "bg-danger/15 text-danger",
  submitted: "bg-accent/15 text-accent",
  resolved: "bg-ink-600 text-accent",
  false_positive: "bg-ink-600 text-slate-400 line-through",
  duplicate: "bg-ink-600 text-slate-400",
  draft: "bg-ink-600 text-slate-300",
  approved: "bg-warn/15 text-warn",
  unverified: "bg-ink-600 text-slate-300",
  verified: "bg-accent/15 text-accent",
  unreachable: "bg-ink-600 text-slate-500",
};

export function StatusBadge({ status }: { status: string }) {
  return (
    <span className={`rounded px-2 py-0.5 font-mono text-[11px] ${STATUS_STYLE[status] ?? "bg-ink-600 text-slate-300"}`}>
      {status.split("_").join(" ")}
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

export function Loading({ label = "Loading…" }: { label?: string }) {
  return <p className="animate-pulse text-sm text-slate-500">{label}</p>;
}

export function ScopeBadge({ status, reason }: { status: string; reason?: string | null }) {
  const style =
    status === "in_scope" ? "bg-accent/15 text-accent" : status === "out_of_scope" ? "bg-danger/15 text-danger" : "bg-ink-600 text-slate-400";
  const label = status === "in_scope" ? "in scope" : status === "out_of_scope" ? "OUT OF SCOPE" : "scope unknown";
  return (
    <span title={reason ?? ""} className={`rounded px-2 py-0.5 font-mono text-[11px] ${style}`}>
      {label}
    </span>
  );
}

const CLASSIFICATION_STYLE: Record<string, string> = {
  verified_local_lab: "border-danger/60 bg-danger/15 text-danger",
  needs_review: "border-warn/60 bg-warn/10 text-warn",
  potential: "border-sky-500/50 bg-sky-500/10 text-sky-300",
  hypothesis: "border-slate-500/50 bg-slate-500/10 text-slate-300",
  informational: "border-slate-600 text-slate-400",
  false_positive: "border-slate-700 text-slate-500 line-through",
};
const CLASSIFICATION_TEXT: Record<string, string> = {
  verified_local_lab: "Verified (lab)",
  needs_review: "Needs review",
  potential: "Potential",
  hypothesis: "Hypothesis",
  informational: "Informational",
  false_positive: "False positive",
};

export function ClassificationBadge({ value }: { value: string | null | undefined }) {
  if (!value) return null;
  return (
    <span
      className={`inline-block rounded border px-1.5 py-0.5 text-[11px] font-medium whitespace-nowrap ${
        CLASSIFICATION_STYLE[value] ?? "border-slate-600 text-slate-400"
      }`}
    >
      {CLASSIFICATION_TEXT[value] ?? value}
    </span>
  );
}

export function ProgressBar({ value }: { value: number }) {
  const pct = Math.max(0, Math.min(100, value));
  return (
    <div className="bg-ink-700 h-2 w-full overflow-hidden rounded" role="progressbar" aria-valuenow={pct}>
      <div className="bg-accent h-full transition-all" style={{ width: `${pct}%` }} />
    </div>
  );
}
